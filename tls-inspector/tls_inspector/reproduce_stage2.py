"""Demostración reproducible de protocolos, panel, historial y CSV de etapa 2."""
import argparse
import http.client
import json
import platform
import ssl
import tempfile
import threading
from contextlib import contextmanager
from importlib.metadata import version
from pathlib import Path
from urllib.parse import urlencode

from .engine import inspect
from .exporting import export_json
from .lab import make_lab
from .lab_services import LabService
from .model import utc_now
from .passive import ROOT, read_json
from .web import make_panel


@contextmanager
def running(server):
    with server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)


def reproduce(output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    results, traces = [], []
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        make_lab(directory)
        for filename in ("ca.pem", "rsa.pem"):
            (output / filename).write_bytes((directory / filename).read_bytes())
        for fixture, protocol, expected_name, ca in (
            ("ssh", "ssh", None, None), ("ssh-banner", "ssh", None, None),
            ("ftp", "ftp", None, None), ("ftps", "ftps", "lab.test", "ca.pem"),
            ("ftps", "ftps", "otro.test", "ca.pem"), ("ftps", "ftps", "lab.test", "other-ca.pem"),
        ):
            with running(LabService(fixture, 0, directory)) as server:
                service = {"ip": "127.0.0.1", "port": server.server_address[1], "protocol": protocol}
                if protocol == "ftps":
                    service.update(expected_name=expected_name, ca_file=str(directory / ca))
                result = inspect(service)
            results.append(result)
            traces.append({"protocol": protocol, "fixture": fixture, "commands_or_auth_attempts": list(server.actions)})
            if fixture == "ssh":
                (output / "ssh-host.pub").write_text(server.host_key.get_name() + " " + server.host_key.get_base64() + "\n", encoding="ascii")
        config = directory / "config.json"
        config.write_text(json.dumps(read_json(ROOT / "examples/config.json")), encoding="utf-8")
        with running(make_panel(config, directory / "history.sqlite3", port=0)) as panel:
            panel.history.add(results)
            def request(method, path, fields=None, headers=None):
                conn = http.client.HTTPConnection("127.0.0.1", panel.server_port, timeout=5)
                req_headers = dict(headers or {})
                body = None
                if fields is not None:
                    body = urlencode(fields)
                    req_headers.update({"Origin": panel.origin, "Content-Type": "application/x-www-form-urlencoded"})
                try:
                    conn.request(method, path, body=body, headers=req_headers)
                    response = conn.getresponse()
                    return response.status, response.read().decode("utf-8-sig"), dict(response.getheaders())
                finally:
                    conn.close()
            document = read_json(ROOT / "examples/passive.json")
            document["records"][0]["observations"]["banner"] = "=1+1"
            import_status, _, _ = request("POST", "/import", {"csrf": panel.csrf, "document": json.dumps(document)})
            page_status, page, headers = request("GET", "/")
            bad_host, _, _ = request("GET", "/", headers={"Host": "example.invalid"})
            bad_csrf, _, _ = request("POST", "/inspect", {"csrf": "invalid", "service_id": "external"})
            csv_status, csv_data, _ = request("GET", "/export.csv")
            all_records = panel.history.list()
        (output / "results.json").write_text(export_json(results), encoding="utf-8")
        (output / "history-export.json").write_text(export_json(all_records), encoding="utf-8")
        (output / "history-export.csv").write_text(csv_data, encoding="utf-8-sig", newline="")
        # No conservar el token de la sesión ni un panel accionable fuera de contexto.
        preview = page.replace(panel.csrf, "TOKEN-OMITIDO-SESION-FINALIZADA")
        preview = preview.replace('href="/style.css"', 'href="style.css"').replace('src="/app.js"', 'src="app.js"')
        preview = preview.replace('<button type="submit">', '<button type="button" disabled>')
        (output / "panel-snapshot.html").write_text(preview, encoding="utf-8")
        assets = Path(__file__).with_name("assets")
        for name in ("style.css", "app.js"):
            (output / name).write_bytes((assets / name).read_bytes())
        panel_evidence = {"page_status": page_status, "passive_import_status": import_status,
                          "bad_host_status": bad_host, "bad_csrf_status": bad_csrf,
                          "csv_status": csv_status, "csv_formula_neutralized": "'=1+1" in csv_data,
                          "security_headers": headers, "protocol_traces": traces,
                          "browser_visual_qa": "pendiente; comprobación HTTP real, sin navegador gráfico"}
        (output / "panel-evidence.json").write_text(export_json(panel_evidence), encoding="utf-8")
    expected = ["completo", "fallido", "completo", "completo", "fallido", "fallido"]
    environment = {"generated_at_utc_local_clock": utc_now(), "platform": platform.platform(),
                   "python": platform.python_version(), "ssl_backend": ssl.OPENSSL_VERSION,
                   "dependencies": {name: version(name) for name in ("cryptography", "service-identity", "jsonschema", "paramiko")},
                   "expected_status_order": expected, "windows": "pendiente de probar",
                   "description": "PKI y servicios educativos sintéticos; conexiones SSH/FTP/FTPS y panel reales en loopback."}
    (output / "environment.json").write_text(export_json(environment), encoding="utf-8")
    if [r["status"] for r in results] != expected or not panel_evidence["csv_formula_neutralized"]:
        raise RuntimeError("Evidencia inesperada; revisa los informes generados.")
    if (page_status, import_status, bad_host, bad_csrf, csv_status) != (200, 303, 403, 403, 200):
        raise RuntimeError("Estados HTTP inesperados.")
    print(f"Evidencia de etapa 2 guardada en {output}; sin claves privadas ni credenciales.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evidencia local de etapa 2; un servicio por vez")
    parser.add_argument("--output-dir", type=Path, required=True)
    reproduce(parser.parse_args().output_dir)
