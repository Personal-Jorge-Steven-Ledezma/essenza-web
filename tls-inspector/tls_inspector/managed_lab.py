import threading
from pathlib import Path

from .engine import validate_service
from .lab import make_lab, make_server
from .lab_services import LabService

ALLOWED = {"http-local", "https-local", "ssh-local", "ftp-local", "ftps-local", "smtp-local", "imap-local"}


def start_lab(runtime, services, service_id, data_directory):
    if service_id not in ALLOWED or service_id not in services:
        raise ValueError("Laboratorio no permitido por la configuración.")
    service = services[service_id]
    validate_service(service)
    if service["ip"] != "127.0.0.1":
        raise ValueError("Estos servidores educativos escuchan solo en 127.0.0.1.")
    with runtime.lock:
        if runtime.stopping.is_set() or runtime.labs:
            raise ValueError("Detén el laboratorio de esta instancia antes de iniciar otro.")
        protocol = service["protocol"]
        directory = Path(data_directory) / "private-lab"
        if protocol in ("https", "ftps", "smtp", "imap"):
            if not (directory / "ca.pem").exists():
                make_lab(directory)
            services[service_id] = service = dict(service, ca_file=str(directory / "ca.pem"))
        server = (make_server(service["port"], directory if protocol == "https" else None)
                  if protocol in ("http", "https") else LabService(protocol, service["port"], directory))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        runtime.labs[service_id] = server
        try:
            thread.start()
        except BaseException:
            runtime.labs.pop(service_id)
            server.server_close()
            raise
    return {"service": service_id, "status": "iniciado", "certificate_source": "PKI educativa local"}
