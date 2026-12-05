"""Servicios y PKI de práctica; las claves privadas permanecen en lab/ local."""
import argparse
import ipaddress
import ssl
import socketserver
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def make_lab(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    outputs = ["ca.pem", "other-ca.pem", "rsa.pem", "rsa.key", "ecdsa.pem", "ecdsa.key"]
    if any((directory / name).exists() for name in outputs):
        raise ValueError("El laboratorio ya tiene archivos; usa otro directorio.")
    now = datetime.now(timezone.utc)

    def base(subject, issuer, key):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=7)))

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA educativa local")])
    ca = (base(ca_name, ca_name, ca_key).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False)
          .sign(ca_key, hashes.SHA256()))
    (directory / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    other_key = ec.generate_private_key(ec.SECP256R1())
    other_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Otra CA educativa")])
    other = (base(other_name, other_name, other_key)
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
             .sign(other_key, hashes.SHA256()))
    (directory / "other-ca.pem").write_bytes(other.public_bytes(serialization.Encoding.PEM))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.test")])
    for label, key in (("rsa", rsa.generate_private_key(public_exponent=65537, key_size=2048)),
                       ("ecdsa", ec.generate_private_key(ec.SECP256R1()))):
        cert = (base(subject, ca_name, key)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(x509.SubjectAlternativeName([
                    x509.DNSName("lab.test"), x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.IPAddress(ipaddress.ip_address("::1"))]), False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), False)
                .sign(ca_key, hashes.SHA256()))
        (directory / f"{label}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        with (directory / f"{label}.key").open("xb") as handle:
            handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
        (directory / f"{label}.key").chmod(0o600)


class LabHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "https://example.invalid/no-visitar")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def make_server(port, directory=None, key_type="rsa"):
    class LoopbackHTTPServer(HTTPServer):
        def server_bind(self):
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]
    server = LoopbackHTTPServer(("127.0.0.1", port), LabHandler)
    try:
        if directory is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(Path(directory) / f"{key_type}.pem"),
                                    str(Path(directory) / f"{key_type}.key"))
            server.socket = context.wrap_socket(server.socket, server_side=True)
        return server
    except BaseException:
        server.server_close()
        raise


def main():
    parser = argparse.ArgumentParser(description="Laboratorio educativo: solo escucha 127.0.0.1")
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate")
    generate.add_argument("--directory", type=Path, default=Path("lab"))
    serve = commands.add_parser("serve")
    serve.add_argument("--protocol", choices=("http", "https", "ssh", "ftp", "ftps", "smtp", "imap"), required=True)
    serve.add_argument("--port", type=int, required=True)
    serve.add_argument("--directory", type=Path, default=Path("lab"))
    serve.add_argument("--key-type", choices=("rsa", "ecdsa"), default="rsa")
    args = parser.parse_args()
    if args.command == "generate":
        make_lab(args.directory)
        print("PKI sintética local creada; vigencia 7 días; no distribuir archivos .key.")
    else:
        if args.protocol in ("http", "https"):
            server = make_server(args.port, args.directory if args.protocol == "https" else None, args.key_type)
        else:
            from .lab_services import LabService
            server = LabService(args.protocol, args.port, args.directory, args.key_type)
        with server:
            print(f"Laboratorio {args.protocol} en 127.0.0.1:{args.port}; detener con Ctrl+C.", flush=True)
            try:
                server.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
