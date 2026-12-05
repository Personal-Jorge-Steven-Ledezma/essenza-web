"""Motor sin CLI: una entrada manual, un socket, destino literal loopback."""
import http.client
import re
import socket
import ssl
from pathlib import Path

from .certificates import add_certificate, name_match, parse_certificate
from .model import observe, report, unknown_crypto
from .passive import read_json
from .runtime import attach, inspection


def validate_service(service):
    required = {"ip", "port", "protocol"}
    if not isinstance(service, dict) or not required <= service.keys():
        raise ValueError("Servicio incompleto.")
    if service.keys() - (required | {"expected_name", "ca_file"}):
        raise ValueError("Campos de configuración desconocidos.")
    if service["ip"] not in ("127.0.0.1", "::1"):
        raise ValueError("Solo se permite exactamente 127.0.0.1 o ::1.")
    if type(service["port"]) is not int or not 1 <= service["port"] <= 65535:
        raise ValueError("Puerto inválido.")
    if service["protocol"] not in ("http", "https", "ssh", "ftp", "ftps", "smtp", "imap"):
        raise ValueError("Protocolo permitido: http, https, ssh, ftp o ftps explícito.")
    if service["protocol"] in ("https", "ftps", "smtp", "imap"):
        name = service.get("expected_name", "")
        if not isinstance(name, str) or len(name) > 253 or not re.fullmatch(r"[A-Za-z0-9.:_-]+", name):
            raise ValueError("TLS requiere un nombre esperado válido para SNI y verificación.")
        if "ca_file" in service and (not isinstance(service["ca_file"], str) or not service["ca_file"]):
            raise ValueError("ca_file debe ser una ruta local no vacía.")
    elif "expected_name" in service or "ca_file" in service:
        raise ValueError("Este protocolo no admite opciones TLS.")


def load_services(config_path):
    config = read_json(config_path)
    if not isinstance(config, dict) or set(config) != {"services"} or not isinstance(config["services"], dict):
        raise ValueError("Configuración: se requiere un objeto services.")
    for service in config["services"].values():
        validate_service(service)
    services = {}
    for service_id, original in config["services"].items():
        if not service_id or len(service_id) > 100:
            raise ValueError("Identificador de servicio inválido.")
        service = dict(original)
        if service.get("ca_file"):
            service["ca_file"] = str((Path(config_path).resolve().parent / service["ca_file"]).resolve())
        services[service_id] = service
    return services


def load_service(config_path, service_id):
    services = load_services(config_path)
    if service_id not in services:
        raise ValueError("El servicio no está permitido explícitamente.")
    return services[service_id]


def connect_loopback(service):
    # No getaddrinfo, proxy, DNS ni conexión basada en el nombre SNI.
    family = socket.AF_INET6 if service["ip"] == "::1" else socket.AF_INET
    sock = attach(socket.socket(family, socket.SOCK_STREAM))
    sock.settimeout(3)
    try:
        sock.connect((service["ip"], service["port"]))
        return sock
    except BaseException:
        sock.close()
        raise


def inspect(service, runtime=None):
    with inspection(runtime):
        return _inspect(service)


def tls_socket(context, raw, service):
    sock = attach(context.wrap_socket(raw, server_hostname=service["expected_name"], do_handshake_on_connect=False))
    try:
        sock.do_handshake()
        return sock
    except BaseException:
        sock.close()
        raise


def _inspect(service):
    validate_service(service)
    result = report("lab", dict(service, ca_file=None) if "ca_file" in service else dict(service),
                    {"kind": "lab", "label": "Conexión local iniciada por el usuario"})
    unknown_crypto(result)
    protocol = service["protocol"]
    is_tls = protocol in ("https", "ftps", "smtp", "imap")
    observe(result, "tls_present", None if is_tls else False,
            "no observado" if is_tls else "observado", "Protocolo sin TLS" if not is_tls else "Pendiente de saludo TLS")
    if is_tls:
        observe(result, "chain_trust", {"status": "no observado"})
        observe(result, "name_match", {"status": "no observado"})
    else:
        observe(result, "chain_trust", {"status": "no aplica: protocolo sin TLS"})
        observe(result, "name_match", {"status": "no aplica: protocolo sin TLS"})
    try:
        context = None
        if is_tls:
            context = ssl.create_default_context(cafile=service.get("ca_file"))
            # La cadena sigue siendo obligatoria; el nombre se verifica por separado.
            context.check_hostname = False
        with connect_loopback(service) as raw:
            if protocol == "ssh":
                from .protocols import inspect_ssh
                inspect_ssh(raw, result)
            elif protocol in ("ftp", "ftps"):
                from .protocols import inspect_ftp
                inspect_ftp(raw, service, result, context)
            elif protocol in ("smtp", "imap"):
                from .protocols import inspect_mail
                inspect_mail(raw, service, result, context)
            elif is_tls:
                with tls_socket(context, raw, service) as secured:
                    if record_tls(secured, service, result):
                        request_http(secured, service, result)
            else:
                request_http(raw, service, result)
    except ssl.SSLCertVerificationError as exc:
        result["status"] = "fallido"
        observe(result, "chain_trust", {"status": "fallida", "verify_code": exc.verify_code,
                                       "reason": exc.verify_message}, "verificado", "OpenSSL CERT_REQUIRED")
        result["errors"].append(str(exc))
    except (OSError, ssl.SSLError, ValueError, http.client.HTTPException) as exc:
        result["status"] = "fallido"
        result["errors"].append(f"{type(exc).__name__}: {exc}")
    return result


def record_tls(secured, service, result):
    observe(result, "tls_present", True, "observado", "Saludo TLS completado")
    observe(result, "chain_trust", {"status": "validada", "revocation": "no verificada"},
            "verificado", "OpenSSL CERT_REQUIRED; CA configurada o almacén predeterminado")
    observe(result, "tls_version", secured.version(), "negociado", "SSLSocket.version")
    observe(result, "cipher_suite", secured.cipher()[0], "negociado", "SSLSocket.cipher (nombre OpenSSL)")
    cert = parse_certificate(secured.getpeercert(binary_form=True))
    add_certificate(result, cert)
    match = name_match(cert, service["expected_name"])
    observe(result, "name_match", match, "verificado", "service-identity; SAN")
    if match["status"] != "coincide":
        result["status"] = "fallido"
        result["errors"].append("El certificado no coincide con el nombre esperado.")
        return False
    return True


def request_http(sock, service, result):
    host = service.get("expected_name", service["ip"])
    if ":" in host:
        host = f"[{host}]"
    message = f"GET / HTTP/1.1\r\nHost: {host}:{service['port']}\r\nConnection: close\r\n\r\n"
    sock.sendall(message.encode("ascii"))
    # HTTPResponse analiza solo cabeceras; no sigue Location ni lee el cuerpo.
    response = http.client.HTTPResponse(sock)
    try:
        response.begin()
        observe(result, "http_status", response.status, "observado", "Respuesta a GET /; sin redirecciones")
        observe(result, "http_location", response.getheader("Location"), "observado", "Cabecera literal; no visitada")
    finally:
        response.close()


def inspect_certificate(path, expected_name=None):
    result = report("local_certificate", {"file": Path(path).name},
                    {"kind": "local_file", "label": "Certificado local"})
    unknown_crypto(result)
    cert = parse_certificate(Path(path).read_bytes())
    add_certificate(result, cert)
    observe(result, "chain_trust", {"status": "no validada"}, "no observado", "Archivo aislado; sin cadena ni almacén")
    if expected_name:
        observe(result, "name_match", name_match(cert, expected_name), "verificado", "service-identity; SAN")
    return result
