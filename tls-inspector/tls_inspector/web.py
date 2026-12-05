"""Panel local: HTML escapado, sin recursos externos y acciones manuales por POST."""
import hmac
import html
import json
import secrets
import socket
import socketserver
import sqlite3
import threading
import os
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from jsonschema import ValidationError

from .engine import inspect, load_services
from .exporting import export_csv, export_json
from .passive import import_records
from .storage import History
from . import __version__
from .runtime import Runtime

ASSETS = Path(__file__).with_name("assets")
PROTOCOLS = ("http", "https", "ssh", "ftp", "ftps", "smtp", "imap")


def esc(value):
    return html.escape(str(value), quote=True)


def evidence_html(reports):
    if not reports:
        return '<p class="empty">Todavía no hay registros.</p>'
    rows = []
    for item in reports:
        target = item["target"]
        destination = target.get("url") or f"{target.get('ip', target.get('file', ''))}:{target.get('port', '')}"
        badge = {"fallido": "failed", "completo": "complete", "pendiente de evidencia": "pending"}[item["status"]]
        observed_at = item["observed_at_utc"] or "fecha de observación no aportada"
        rows.append(f'''<article class="record"><div class="record-head"><strong>{esc(destination)}</strong>
          <span class="badge {badge}">{esc(item['status'])}</span></div>
          <p>{esc(item['mode'])} · {esc(item['source']['kind'])} · {esc(observed_at)}</p>
          <p>Intercambio: {esc(item['interpretation']['key_exchange'])}<br>
          Autenticación: {esc(item['interpretation']['authentication'])}</p>
          <details><summary>Ver evidencia, fuente y errores</summary><pre>{esc(export_json([item]))}</pre></details></article>''')
    return "".join(rows)


def render_page(services, history, token, runtime=None):
    from .pages import render_dashboard
    return render_dashboard(services, history, token, runtime, evidence_html)


class PanelHandler(BaseHTTPRequestHandler):
    server_version = f"TLSInspector/{__version__}"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def log_message(self, *args):
        pass

    def send_body(self, status, body, content_type="text/html; charset=utf-8", filename=None, location=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def valid_host(self):
        return self.headers.get_all("Host") == [self.server.authority]

    def do_GET(self):
        if not self.valid_host():
            self.send_body(403, "Host no permitido.", "text/plain; charset=utf-8")
            return
        if self.path == "/":
            self.send_body(200, render_page(self.server.services, self.server.history, self.server.csrf, self.server.runtime))
        elif self.path in ("/about.json", "/health"):
            from .about import diagnostics
            data = diagnostics(self.server.runtime) if self.path == "/about.json" else {"version": __version__, "closing": self.server.runtime.stopping.is_set()}
            self.send_body(200, export_json(data), "application/json; charset=utf-8")
        elif self.path == "/export.cbom.json":
            from .cbom import make_cbom
            self.send_body(200, export_json(make_cbom(self.server.history.list())), "application/json; charset=utf-8", "tls-inspector-cbom.json")
        elif self.path == "/guides":
            from .guides import guide_page
            self.send_body(200, guide_page())
        elif self.path in ("/style.css", "/app.js"):
            name = self.path[1:]
            mime = "text/css" if name.endswith(".css") else "text/javascript"
            self.send_body(200, (ASSETS / name).read_bytes(), mime + "; charset=utf-8")
        elif self.path in ("/export.json", "/export.csv"):
            records = self.server.history.list()
            if self.path.endswith(".csv"):
                self.send_body(200, "\ufeff" + export_csv(records), "text/csv; charset=utf-8", "tls-inspector.csv")
            else:
                self.send_body(200, export_json(records), "application/json; charset=utf-8", "tls-inspector.json")
        else:
            self.send_body(404, "Ruta no disponible.", "text/plain; charset=utf-8")

    def do_POST(self):
        if not self.valid_host() or self.headers.get_all("Origin") != [self.server.origin]:
            self.close_connection = True
            self.send_body(403, "Origen no permitido.", "text/plain; charset=utf-8")
            return
        if self.headers.get("Sec-Fetch-Site") not in (None, "same-origin"):
            self.close_connection = True
            self.send_body(403, "Solicitud entre sitios rechazada.", "text/plain; charset=utf-8")
            return
        try:
            if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
                raise ValueError("Se requiere una longitud única y explícita.")
            length = int(self.headers["Content-Length"])
            if not 0 < length <= 16_000_000:
                raise ValueError("Solicitud demasiado grande o vacía (máximo 16 MB).")
            if self.headers.get("Content-Type", "").split(";", 1)[0].strip() != "application/x-www-form-urlencoded":
                raise ValueError("Tipo de formulario no permitido.")
            body = self.rfile.read(length)
            if len(body) != length:
                raise ValueError("Formulario incompleto.")
            values = parse_qs(body.decode("utf-8"), keep_blank_values=True, max_num_fields=20)
            if any(len(v) != 1 for v in values.values()):
                raise ValueError("Campos duplicados.")
            form = {k: v[0] for k, v in values.items()}
            if not hmac.compare_digest(form.pop("csrf", ""), self.server.csrf):
                self.send_body(403, "Token de formulario inválido.", "text/plain; charset=utf-8")
                return
            if self.path == "/shutdown":
                if form:
                    raise ValueError("Formulario de cierre inválido.")
                self.server.runtime.stopping.set()
                self.send_body(200, '<!doctype html><html lang="es"><meta charset="utf-8"><title>Cierre solicitado</title><h1>Cierre solicitado</h1><p id="shutdown-state">Esperando a que este panel deje de responder…</p><script src="/app.js" defer></script></html>')
                server = self.server
                def close_owned():
                    server.runtime.stop()
                    server.shutdown()
                    server.server_close()
                threading.Thread(target=close_owned, daemon=True).start()
                return
            if self.server.runtime.stopping.is_set():
                self.send_body(409, "Cierre en curso.", "text/plain; charset=utf-8")
                return
            if not self.server.action_lock.acquire(blocking=False):
                self.send_body(409, "Hay una acción en curso; vuelve a intentarlo al terminar.", "text/plain; charset=utf-8")
                return
            try:
                if self.handle_tool(form):
                    return
                reports = self.run_action(form)
                self.server.history.add(reports)
            finally:
                self.server.action_lock.release()
            self.send_body(303, "", location="/#historial")
        except (ValueError, TypeError, KeyError, UnicodeError, RecursionError, ValidationError, sqlite3.Error, OSError) as exc:
            self.close_connection = True
            self.send_body(400, f"Entrada rechazada: {exc}", "text/plain; charset=utf-8")

    def handle_tool(self, form):
        from .bundles import make_zip, verify_zip, CATEGORIES
        from .comparison import compare
        if self.path == "/preferences":
            if set(form) - {"category_" + c for c in CATEGORIES} or any(value != "1" for value in form.values()):
                raise ValueError("Preferencias inválidas.")
            self.server.history.preference([c for c in CATEGORIES if form.get("category_" + c) == "1"])
            self.send_body(303, "", location="/#configuracion")
        elif self.path == "/bundle":
            if set(form) - ({"report_id"} | {"category_" + c for c in CATEGORIES}):
                raise ValueError("Categoría no permitida.")
            chosen = [c for c in CATEGORIES if form.get("category_" + c) == "1"]
            self.server.history.preference(chosen)
            record = self.server.history.get(form["report_id"])
            self.send_body(200, make_zip([record], chosen), "application/zip", "tls-inspector-evidencia.zip")
        elif self.path == "/compare":
            if set(form) != {"before", "after"}:
                raise ValueError("Selecciona dos registros.")
            self.result_page("Comparación de evidencia", compare(self.server.history.get(form["before"]), self.server.history.get(form["after"])))
        elif self.path == "/verify-zip":
            if set(form) != {"data"}:
                raise ValueError("Formulario inválido.")
            self.result_page("Integridad del paquete", verify_zip(base64.b64decode(form["data"], validate=True)))
        elif self.path == "/mosca":
            from .pqc import mosca
            if set(form) != {"x", "y", "z"}:
                raise ValueError("Escenario inválido.")
            self.result_page("Escenario de Mosca", mosca(form["x"], form["y"], form["z"]))
        elif self.path == "/lab-stop":
            if form:
                raise ValueError("Acción inválida.")
            self.server.runtime.stop_labs()
            self.send_body(303, "", location="/#laboratorios-gestionados")
        elif self.path == "/lab-start":
            from .managed_lab import start_lab
            if set(form) != {"service_id"}:
                raise ValueError("Selecciona un laboratorio.")
            start_lab(self.server.runtime, self.server.services, form["service_id"], self.server.history.path.parent)
            self.send_body(303, "", location="/#laboratorios-gestionados")
        else:
            return False
        return True

    def result_page(self, title, data):
        back = "historial" if self.path == "/verify-zip" else "comparar"
        self.send_body(200, f'<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(title)} · TLS Inspector {__version__}</title><link rel="stylesheet" href="/style.css"></head><body><main class="result-page"><p class="eyebrow">TLS INSPECTOR {__version__} · EVIDENCIA LOCAL</p><h1>{esc(title)}</h1><div class="card"><pre>{esc(export_json(data))}</pre></div><a class="button secondary" href="/#{back}">Volver al panel</a></main></body></html>')

    def run_action(self, form):
        if self.path == "/inspect":
            from .bundles import CATEGORIES
            allowed = {"service_id", "operator", "export_preferences"} | {"category_" + c for c in CATEGORIES}
            if set(form) - allowed or form.get("service_id") not in self.server.services:
                raise ValueError("Selecciona un único servicio permitido.")
            operator = form.get("operator", "").strip()
            if len(operator) > 80 or any(ord(c) < 32 or ord(c) == 127 for c in operator):
                raise ValueError("Operador inválido (máximo 80 caracteres, sin controles).")
            if "export_preferences" in form and form["export_preferences"] != "1":
                raise ValueError("Marcador de preferencias inválido.")
            if "export_preferences" in form or any(key.startswith("category_") for key in form):
                if any(form[key] != "1" for key in form if key.startswith("category_")):
                    raise ValueError("Preferencia de exportación inválida.")
                self.server.history.preference([c for c in CATEGORIES if form.get("category_" + c) == "1"])
            result = inspect(self.server.services[form["service_id"]], runtime=self.server.runtime)
            if operator:
                from .model import observe
                observe(result, "operator", operator, "observado por la fuente", "Identificador declarado por el usuario; no autenticación de identidad")
                result["observations"]["operator"]["source"] = {"kind": "manual", "label": "Operador declarado en el panel"}
            return [result]
        if self.path == "/scenario":
            from .pqc import import_pqc, scenario
            if set(form) != {"profile"}:
                raise ValueError("Perfil inválido.")
            return [import_pqc(scenario(form["profile"]))]
        if self.path == "/pqc-import":
            from .pqc import import_pqc
            if set(form) != {"document"}:
                raise ValueError("Importación inválida.")
            return [import_pqc(json.loads(form["document"]))]
        if self.path == "/evidence-file":
            from .local_evidence import read_evidence
            if set(form) != {"data", "kind", "filename"}:
                raise ValueError("Archivo inválido.")
            return [read_evidence(form["kind"], base64.b64decode(form["data"], validate=True), form["filename"])]
        if self.path == "/import":
            if set(form) != {"document"}:
                raise ValueError("Importación inválida.")
            def unique(pairs):
                result = {}
                for key, val in pairs:
                    if key in result:
                        raise ValueError("Clave JSON duplicada.")
                    result[key] = val
                return result
            return import_records(json.loads(form["document"], object_pairs_hook=unique))
        if self.path == "/add":
            required = {"url", "name", "ip", "port", "protocol", "observed_at", "source_kind", "source_label", "banner"}
            if set(form) != required:
                raise ValueError("Captura manual incompleta.")
            row = {k: form[k] for k in ("url", "name", "ip", "protocol", "observed_at")}
            row["port"] = int(form["port"])
            row["source"] = {"kind": form["source_kind"], "label": form["source_label"]}
            row["observations"] = {"banner": form["banner"]} if form["banner"] else {}
            return import_records({"records": [row]})
        raise ValueError("Acción no disponible.")


def make_panel(config, db, host="127.0.0.1", port=8765):
    if host not in ("127.0.0.1", "::1") or type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("El panel solo permite loopback y un puerto individual.")
    services = load_services(config)
    history = History(db)
    class LocalServer(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if host == "::1" else socket.AF_INET
        daemon_threads = True
        # En Unix permite reinicio tras TIME_WAIT; no habilita SO_REUSEPORT ni dos listeners.
        # Windows utiliza exclusividad explícita antes de bind.
        allow_reuse_address = os.name != "nt"

        def server_bind(self):
            if os.name == "nt":
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address[:2]
    server = LocalServer((host, port), PanelHandler)
    address = f"[{host}]" if host == "::1" else host
    server.authority = f"{address}:{server.server_port}"
    server.origin = "http://" + server.authority
    server.services, server.history = services, history
    server.csrf = secrets.token_hex(32)
    server.action_lock = threading.Lock()
    server.runtime = Runtime()
    return server


def serve(config, db, host, port):
    with make_panel(config, db, host, port) as server:
        print(f"Panel: {server.origin}/ · detener con Ctrl+C", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.runtime.stop()
