"""Servicios SSH/FTP/FTPS de práctica, sin cuentas ni transferencias."""
import socketserver
import socket
import ssl
import threading
import time

import paramiko


class NoAuthentication(paramiko.ServerInterface):
    def __init__(self, actions):
        self.actions = actions

    def check_auth_none(self, username):
        self.actions.append("auth_none")
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username, password):
        self.actions.append("auth_password")
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.actions.append("auth_publickey")
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        self.actions.append("channel")
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


class ServiceHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        protocol = self.server.protocol
        if protocol in ("smtp", "imap"):
            self.handle_mail(protocol)
            return
        if protocol == "ssh":
            transport = paramiko.Transport(self.request)
            transport.set_log_channel("tls_inspector.ssh")
            transport.local_version = "SSH-2.0-TLSInspector_Lab"
            transport.add_server_key(self.server.host_key)
            try:
                transport.start_server(server=NoAuthentication(self.server.actions))
                deadline = time.monotonic() + 5
                while transport.is_active() and time.monotonic() < deadline:
                    self.server.stopping.wait(.02)
                    if self.server.stopping.is_set():
                        break
            except (paramiko.SSHException, OSError, EOFError):
                pass
            finally:
                transport.close()
            return
        if protocol == "ssh-banner":
            self.request.sendall(b"SSH-2.0-SoloBanner_Educativo\r\n")
            # Cierre ordenado: un close con datos entrantes sin leer puede producir RST
            # y descartar el banner en Windows. No hay negociación ni autenticación.
            self.request.shutdown(socket.SHUT_WR)
            try:
                for _ in range(16):
                    if not self.request.recv(8192):
                        break
            except OSError:
                pass
            return
        self.request.sendall(b"220-Laboratorio educativo\r\n220 Sin inicio de sesion\r\n")
        with self.request.makefile("rb") as stream:
            line = stream.readline(8193)
        if not line:
            return
        command = line.decode("ascii", errors="replace").strip()
        self.server.actions.append(command)
        if protocol != "ftps" or command != "AUTH TLS":
            self.request.sendall(b"500 Comando no permitido\r\n")
            return
        self.request.sendall(b"234 Iniciar TLS\r\n")
        try:
            with self.server.tls_context.wrap_socket(self.request, server_side=True) as secured:
                # El inspector debe cerrar sin USER/PASS, PBSZ/PROT ni comandos de datos.
                extra = secured.recv(8192)
                if extra:
                    self.server.actions.append("comando tras TLS")
        except (ssl.SSLError, OSError):
            pass


    def handle_mail(self, protocol):
        sock = self.request
        secured = None
        sock.sendall(b"220 lab.test SMTP educativo\r\n" if protocol == "smtp" else b"* OK IMAP educativo\r\n")
        stream = sock.makefile("rb")
        try:
            for _ in range(5):
                line = stream.readline(8193)
                if not line:
                    break
                command = line.decode("ascii", "replace").strip()
                self.server.actions.append(command)
                if protocol == "smtp" and command.upper().startswith("EHLO "):
                    sock.sendall(b"250-lab.test\r\n250 STARTTLS\r\n")
                elif protocol == "smtp" and command == "STARTTLS":
                    sock.sendall(b"220 Iniciar TLS\r\n")
                    stream.close()
                    secured = sock = self.server.tls_context.wrap_socket(sock, server_side=True)
                    stream = sock.makefile("rb")
                elif protocol == "imap" and command.upper().endswith(" CAPABILITY"):
                    tag = command.split()[0].encode("ascii")
                    sock.sendall(b"* CAPABILITY IMAP4rev1 STARTTLS\r\n" + tag + b" OK Capability\r\n")
                elif protocol == "imap" and command.upper().endswith(" STARTTLS"):
                    tag = command.split()[0].encode("ascii")
                    sock.sendall(tag + b" OK Iniciar TLS\r\n")
                    stream.close()
                    secured = sock = self.server.tls_context.wrap_socket(sock, server_side=True)
                    stream = sock.makefile("rb")
                else:
                    break
        except (OSError, ssl.SSLError):
            pass
        finally:
            stream.close()
            if secured:
                secured.close()


class LabService(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, protocol, port, directory=None, key_type="rsa"):
        if protocol not in ("ssh", "ssh-banner", "ftp", "ftps", "smtp", "imap"):
            raise ValueError("Servicio de práctica inválido.")
        self.protocol, self.actions = protocol, []
        self.stopping = threading.Event()
        if protocol == "ssh":
            self.host_key = paramiko.RSAKey.generate(2048)
        if protocol in ("ftps", "smtp", "imap"):
            from pathlib import Path
            self.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls_context.load_cert_chain(str(Path(directory) / f"{key_type}.pem"),
                                            str(Path(directory) / f"{key_type}.key"))
        super().__init__(("127.0.0.1", port), ServiceHandler)

    def shutdown(self):
        self.stopping.set()
        super().shutdown()
