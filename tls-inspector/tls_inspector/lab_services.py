"""Servicios SSH/FTP/FTPS de práctica, sin cuentas ni transferencias."""
import socketserver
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


class LabService(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, protocol, port, directory=None, key_type="rsa"):
        if protocol not in ("ssh", "ssh-banner", "ftp", "ftps"):
            raise ValueError("Servicio de práctica inválido.")
        self.protocol, self.actions = protocol, []
        self.stopping = threading.Event()
        if protocol == "ssh":
            self.host_key = paramiko.RSAKey.generate(2048)
        if protocol == "ftps":
            from pathlib import Path
            self.tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls_context.load_cert_chain(str(Path(directory) / f"{key_type}.pem"),
                                            str(Path(directory) / f"{key_type}.key"))
        super().__init__(("127.0.0.1", port), ServiceHandler)

    def shutdown(self):
        self.stopping.set()
        super().shutdown()
