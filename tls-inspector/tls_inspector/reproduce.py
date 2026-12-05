"""Generar evidencias de práctica secuenciales, sin conservar claves privadas."""
import argparse
import json
import platform
import ssl
import tempfile
import threading
from importlib.metadata import version
from pathlib import Path

from .engine import inspect
from .lab import make_lab, make_server
from .model import utc_now
from .passive import ROOT, import_records, read_json


def reproduce(output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    results = []
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        make_lab(directory)
        for name in ("ca.pem", "rsa.pem", "ecdsa.pem"):
            (output / name).write_bytes((directory / name).read_bytes())
        for protocol, key_type, expected_name, ca in (
            ("http", "rsa", None, None), ("https", "rsa", "lab.test", "ca.pem"),
            ("https", "rsa", "otro.test", "ca.pem"), ("https", "rsa", "lab.test", "other-ca.pem"),
            ("https", "ecdsa", "lab.test", "ca.pem"),
        ):
            with make_server(0, directory if protocol == "https" else None, key_type) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    service = {"ip": "127.0.0.1", "port": server.server_port, "protocol": protocol}
                    if protocol == "https":
                        service.update(expected_name=expected_name, ca_file=str(directory / ca))
                    results.append(inspect(service))
                finally:
                    server.shutdown()
                    thread.join(timeout=5)
    results.extend(import_records(read_json(ROOT / "examples/passive.json")))
    (output / "results.json").write_text(json.dumps(results, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")
    environment = {
        "generated_at_utc_local_clock": utc_now(), "python": platform.python_version(),
        "platform": platform.platform(), "ssl_backend": ssl.OPENSSL_VERSION,
        "dependencies": {name: version(name) for name in ("cryptography", "service-identity", "jsonschema")},
        "description": "Conexiones reales solo a loopback con PKI sintética; inventario importado sintético.",
        "expected_status_order": ["completo", "completo", "fallido", "fallido", "completo", "completo", "completo"],
        "windows": "pendiente de probar", "timestamp_validation": "no implementada",
    }
    (output / "environment.json").write_text(json.dumps(environment, indent=2) + "\n", encoding="utf-8")
    if [r["status"] for r in results] != environment["expected_status_order"]:
        raise RuntimeError("Los resultados no coinciden con los estados esperados; revisa results.json.")
    print(f"Evidencia guardada en {output}; contiene únicamente certificados públicos e informes.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Reproducir evidencia educativa local; un servicio por vez")
    parser.add_argument("--output-dir", type=Path, required=True, help="Directorio nuevo")
    reproduce(parser.parse_args().output_dir)
