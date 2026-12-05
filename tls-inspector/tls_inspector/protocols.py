"""SSH antes de autenticar y FTP/FTPS sin sesiones de usuario ni canal de datos."""
import ftplib
import logging

import paramiko

from .model import observe

logging.getLogger("tls_inspector.ssh").addHandler(logging.NullHandler())


def inspect_ssh(sock, result):
    for field in ("ssh_banner", "ssh_key_exchange", "ssh_host_algorithm", "ssh_host_key", "ssh_handshake"):
        observe(result, field)
    observe(result, "ssh_host_key_trust", {"status": "no verificada"}, "no observado",
            "No se consulta known_hosts; una huella no prueba la identidad del servicio")
    transport = paramiko.Transport(sock)
    transport.banner_timeout = 3
    transport.handshake_timeout = 3
    # Evitar volcar paquetes o claves a logs. Los errores se guardan en el informe.
    transport.set_log_channel("tls_inspector.ssh")
    try:
        transport.start_client(timeout=3)
        if not transport.is_active():
            raise paramiko.SSHException("No se completó el transporte SSH.")
        key = transport.get_remote_server_key()
        observe(result, "ssh_handshake", {"complete": True, "user_authentication": "no intentada"},
                "observado", "Paramiko Transport.start_client; sin auth ni canales")
        observe(result, "ssh_host_key", {"type": key.get_name(), "size_bits": key.get_bits(),
                                         "sha256": key.fingerprint}, "observado",
                "Paramiko get_remote_server_key: clave recibida después del intercambio")
        # get_name identifica la clave, no el algoritmo de firma negociado (p.ej. rsa-sha2-512).
        classical = {"ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}
        if key.get_name() in classical:
            result["interpretation"]["authentication"] = "clásico (clave de host); identidad del host no verificada"
        for field in ("ssh_key_exchange", "ssh_host_algorithm", "handshake_signature"):
            observe(result, field, method="Sin API pública estable para el valor negociado en el adaptador Paramiko")
    except (paramiko.SSHException, EOFError, OSError, ValueError) as exc:
        result["status"] = "fallido"
        result["errors"].append(f"SSH: {type(exc).__name__}: {exc}")
    finally:
        if transport.remote_version:
            observe(result, "ssh_banner", transport.remote_version, "anunciado", "Identificación remota recibida por Paramiko")
        transport.close()


def inspect_ftp(sock, service, result, context):
    from .engine import record_tls, tls_socket
    observe(result, "ftp_greeting")
    if service["protocol"] == "ftps":
        observe(result, "ftps_control_tls", False, "no observado", "Pendiente de AUTH TLS")
        observe(result, "ftps_data_protection", method="Solo canal de control; no se abre ni prueba canal de datos")
    ftp = ftplib.FTP(timeout=3)
    ftp.sock = sock
    ftp.file = sock.makefile("r", encoding="utf-8", errors="replace")
    try:
        # getresp aplica límites de longitud por línea. El saludo completo tiene límite adicional.
        ftp.maxline = 8192
        greeting = bounded_ftp_response(ftp)
        observe(result, "ftp_greeting", greeting, "anunciado", "Saludo recibido; sin USER/PASS")
        if not greeting.startswith("220"):
            raise ValueError("El servicio FTP no anunció disponibilidad 220.")
        if service["protocol"] == "ftps":
            ftp.putcmd("AUTH TLS")
            reply = bounded_ftp_response(ftp)
            observe(result, "ftp_auth_tls_response", reply, "observado", "Respuesta del control a AUTH TLS")
            if not reply.startswith("234"):
                raise ValueError("AUTH TLS no fue aceptado con código 234.")
            ftp.file.close()
            ftp.file = None
            with tls_socket(context, sock, service) as secured:
                observe(result, "ftps_control_tls", True, "observado", "Saludo TLS del canal de control completado")
                record_tls(secured, service, result)
            # No PBSZ, PROT, PASV, PORT, LIST, RETR, STOR, USER ni PASS.
    except ftplib.all_errors as exc:
        # Los fallos de certificado mantienen el manejo específico en engine.inspect.
        import ssl
        if isinstance(exc, ssl.SSLCertVerificationError):
            raise
        result["status"] = "fallido"
        result["errors"].append(f"FTP: {type(exc).__name__}: {exc}")
    finally:
        ftp.close()


def bounded_ftp_response(ftp):
    """Usar el parser FTP estándar limitando también número de líneas."""
    original = ftp.getline
    count = 0
    def getline():
        nonlocal count
        count += 1
        if count > 16:
            raise ValueError("Respuesta FTP demasiado larga (16 líneas máximo).")
        return original()
    ftp.getline = getline
    try:
        return ftp.getresp()
    finally:
        ftp.getline = original


def inspect_mail(sock, service, result, context):
    """Clientes estándar sobre el socket ya conectado; no LOGIN ni envío de correo."""
    import smtplib
    import imaplib
    from .engine import tls_socket, record_tls
    protocol = service["protocol"]
    if protocol == "smtp":
        client = smtplib.SMTP(local_hostname="lab.test", timeout=3)
        client.sock = sock
        try:
            code, greeting = client.getreply()
            observe(result, "mail_greeting", greeting.decode("utf-8", "replace"), "anunciado", "Saludo SMTP")
            if code != 220:
                raise ValueError("SMTP requiere saludo 220.")
            if client.ehlo("lab.test")[0] != 250 or not client.has_extn("starttls"):
                raise ValueError("SMTP no anunció STARTTLS; no se continúa en claro.")
            code, reply = client.docmd("STARTTLS")
            if code != 220:
                raise ValueError("SMTP rechazó STARTTLS.")
            if client.file:
                client.file.close()
                client.file = None
            with tls_socket(context, sock, service) as secured:
                record_tls(secured, service, result)
        except smtplib.SMTPException as exc:
            raise ValueError(f"SMTP: {exc}") from exc
        finally:
            client.close()
    else:
        # IMAP4.open es el punto público de extensión; impide DNS y reconexiones.
        class LocalIMAP(imaplib.IMAP4):
            def open(self, host="", port=143, timeout=None):
                self.host, self.port, self.sock = host, port, sock
                self.file = sock.makefile("rb")
        client = LocalIMAP(service["expected_name"], service["port"], timeout=3)
        try:
            observe(result, "mail_greeting", client.welcome.decode("utf-8", "replace"), "anunciado", "Saludo IMAP")
            if "STARTTLS" not in client.capabilities:
                raise ValueError("IMAP no anunció STARTTLS; no se continúa en claro.")
            class TrackedContext:
                def wrap_socket(self, raw, server_hostname=None):
                    return tls_socket(context, raw, service)
            client.starttls(ssl_context=TrackedContext())
            record_tls(client.sock, service, result)
        except imaplib.IMAP4.error as exc:
            raise ValueError(f"IMAP: {exc}") from exc
        finally:
            client.shutdown()
