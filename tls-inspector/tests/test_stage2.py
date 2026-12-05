import csv
import http.client
import io
import json
import re
import sqlite3
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from jsonschema import Draft202012Validator, FormatChecker

from tls_inspector.__main__ import main
from tls_inspector.engine import inspect
from tls_inspector.exporting import export_csv, safe_cell
from tls_inspector.lab import make_lab
from tls_inspector.lab_services import LabService
from tls_inspector.passive import ROOT, import_records, read_json
from tls_inspector.storage import History
from tls_inspector.web import make_panel, render_page


def val(result, field):
    return result["observations"][field]["value"]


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


class ProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temp.name)
        make_lab(cls.directory)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def service(self, server, protocol):
        result = {"ip": "127.0.0.1", "port": server.server_address[1], "protocol": protocol}
        if protocol == "ftps":
            result.update(expected_name="lab.test", ca_file=str(self.directory / "ca.pem"))
        return result

    def test_ssh_gets_host_key_and_banner_without_authentication_or_channels(self):
        with running(LabService("ssh", 0)) as server:
            with patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
                result = inspect(self.service(server, "ssh"))
        self.assertEqual(result["status"], "completo", result["errors"])
        self.assertEqual(result["observations"]["ssh_banner"]["level"], "anunciado")
        self.assertEqual(val(result, "ssh_banner"), "SSH-2.0-TLSInspector_Lab")
        self.assertEqual(val(result, "ssh_host_key")["type"], "ssh-rsa")
        self.assertEqual(val(result, "ssh_host_key")["size_bits"], 2048)
        self.assertEqual(val(result, "ssh_host_key")["sha256"], server.host_key.fingerprint)
        self.assertEqual(val(result, "ssh_handshake")["user_authentication"], "no intentada")
        self.assertIsNone(val(result, "ssh_key_exchange"))
        self.assertIsNone(val(result, "ssh_host_algorithm"))
        self.assertEqual(result["interpretation"]["key_exchange"], "no observado")
        self.assertEqual(server.actions, [])
        Draft202012Validator(read_json(ROOT / "report.schema.json"), format_checker=FormatChecker()).validate([result])

    def test_ssh_banner_alone_does_not_prove_negotiation(self):
        with running(LabService("ssh-banner", 0)) as server:
            result = inspect(self.service(server, "ssh"))
        self.assertEqual(result["status"], "fallido")
        self.assertEqual(val(result, "ssh_banner"), "SSH-2.0-SoloBanner_Educativo")
        self.assertIsNone(val(result, "ssh_host_key"))
        self.assertIsNone(val(result, "ssh_handshake"))
        self.assertIsNone(val(result, "ssh_key_exchange"))

    def test_ftp_only_reads_multiline_greeting(self):
        with running(LabService("ftp", 0)) as server:
            result = inspect(self.service(server, "ftp"))
        self.assertEqual(result["status"], "completo", result["errors"])
        self.assertIn("220-Laboratorio", val(result, "ftp_greeting"))
        self.assertEqual(server.actions, [])
        self.assertFalse(val(result, "tls_present"))

    def test_ftps_only_auth_tls_control_without_login_or_data_commands(self):
        with running(LabService("ftps", 0, self.directory)) as server:
            result = inspect(self.service(server, "ftps"))
        self.assertEqual(result["status"], "completo", result["errors"])
        self.assertEqual(server.actions, ["AUTH TLS"])
        self.assertTrue(val(result, "ftps_control_tls"))
        self.assertTrue(val(result, "tls_present"))
        self.assertIsNone(val(result, "ftps_data_protection"))
        self.assertEqual(val(result, "chain_trust")["status"], "validada")
        self.assertEqual(val(result, "name_match")["status"], "coincide")
        self.assertEqual(val(result, "certificate")["public_key"]["type"], "RSA")
        self.assertNotIn("http_status", result["observations"])

    def test_ftps_wrong_name_is_failed_and_control_only(self):
        with running(LabService("ftps", 0, self.directory)) as server:
            service = self.service(server, "ftps")
            service["expected_name"] = "otro.test"
            result = inspect(service)
        self.assertEqual(result["status"], "fallido")
        self.assertEqual(val(result, "chain_trust")["status"], "validada")
        self.assertEqual(val(result, "name_match")["status"], "no coincide")
        self.assertEqual(server.actions, ["AUTH TLS"])

    def test_ftps_untrusted_chain_has_no_insecure_retry(self):
        from tls_inspector.engine import connect_loopback
        with running(LabService("ftps", 0, self.directory)) as server:
            service = self.service(server, "ftps")
            service["ca_file"] = str(self.directory / "other-ca.pem")
            with patch("tls_inspector.engine.connect_loopback", wraps=connect_loopback) as connect:
                result = inspect(service)
        self.assertEqual(result["status"], "fallido")
        self.assertEqual(connect.call_count, 1)
        self.assertEqual(val(result, "chain_trust")["status"], "fallida")
        self.assertIsNone(val(result, "certificate"))
        self.assertEqual(server.actions, ["AUTH TLS"])

    def test_ftps_rejected_auth_does_not_start_tls(self):
        with running(LabService("ftp", 0)) as server:
            result = inspect(self.service(server, "ftps"))
        self.assertEqual(result["status"], "fallido")
        self.assertFalse(val(result, "ftps_control_tls"))
        self.assertIsNone(val(result, "tls_version"))
        self.assertEqual(server.actions, ["AUTH TLS"])


class StorageAndExportTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.history = History(self.directory / "history.sqlite3")
        self.records = import_records(read_json(ROOT / "examples/passive.json"))

    def tearDown(self):
        self.temp.cleanup()

    def test_history_roundtrip_is_local_and_keeps_source_evidence(self):
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            self.history.add(self.records)
            results = History(self.history.path).list(mode="passive")
        self.assertEqual({r["id"] for r in results}, {r["id"] for r in self.records})
        self.assertTrue(all(r["source"]["kind"] == "synthetic" for r in results))

    def test_history_insert_is_atomic(self):
        duplicate = self.records[0]
        with self.assertRaises(sqlite3.IntegrityError):
            self.history.add([duplicate, duplicate])
        self.assertEqual(self.history.list(), [])

    def test_csv_neutralizes_formulas_after_controls_and_unicode_whitespace(self):
        for payload in ("=1+1", "+SUM(1,1)", "-1+2", "@SUM(1,1)", " \t=1", "\r\n+1", "\u200b=1", "\ufeff@A1", "\u00a0-2"):
            with self.subTest(payload=payload):
                self.assertTrue(safe_cell(payload).startswith("'"))
        self.assertEqual(safe_cell("texto, con comillas \" y salto\n"), "texto, con comillas \" y salto\n")
        self.records[0]["observations"]["cipher_suite"]["value"] = " \t=WEBSERVICE(\"https://example.invalid\")"
        data = list(csv.DictReader(io.StringIO(export_csv(self.records))))
        row = next(r for r in data if r["field"] == "cipher_suite")
        self.assertTrue(row["value"].startswith("'"))
        self.assertEqual(row["evidence_level"], "sintético")
        self.assertIn("observed_at_utc", row)

    def test_cli_history_and_exports_do_not_contact_inventory(self):
        self.history.add(self.records)
        output = self.directory / "export.csv"
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            result = main(["--db", str(self.history.path), "--output", str(output), "export", "--format", "csv"])
        self.assertEqual(result, 0)
        self.assertIn('"evidence_level"', output.read_text(encoding="utf-8"))


class PanelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.config = self.directory / "config.json"
        self.config.write_text(json.dumps({"services": {"ftp": {"ip": "127.0.0.1", "port": 2121, "protocol": "ftp"}}}), encoding="utf-8")
        self.panel_context = running(make_panel(self.config, self.directory / "history.sqlite3", port=0))
        self.panel = self.panel_context.__enter__()

    def tearDown(self):
        self.panel_context.__exit__(None, None, None)
        self.temp.cleanup()

    def request(self, method, path, fields=None, headers=None):
        headers = dict(headers or {})
        body = None
        if fields is not None:
            body = urlencode(fields)
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
            headers.setdefault("Origin", self.panel.origin)
        conn = http.client.HTTPConnection("127.0.0.1", self.panel.server_port, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, response.read().decode("utf-8-sig"), dict(response.getheaders())
        finally:
            conn.close()

    def test_dashboard_has_protocol_cards_no_automatic_inspection_and_security_headers(self):
        with patch("tls_inspector.web.inspect", side_effect=AssertionError("Inspección automática")):
            status, page, headers = self.request("GET", "/")
        self.assertEqual(status, 200)
        for protocol in ("HTTP", "HTTPS", "SSH", "FTP", "FTPS"):
            self.assertIn(f"<h3>{protocol}</h3>", page)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")

    def test_host_origin_csrf_and_cross_site_actions_are_rejected(self):
        valid = {"csrf": self.panel.csrf, "service_id": "ftp"}
        cases = [({"Host": "evil.invalid"}, valid), ({"Origin": "https://evil.invalid"}, valid),
                 ({}, {"csrf": "invalid", "service_id": "ftp"}), ({"Sec-Fetch-Site": "cross-site"}, valid)]
        with patch("tls_inspector.web.inspect", side_effect=AssertionError("Tráfico")):
            for headers, fields in cases:
                with self.subTest(headers=headers, fields=list(fields)):
                    self.assertEqual(self.request("POST", "/inspect", fields, headers)[0], 403)
        self.assertEqual(self.request("GET", "/", headers={"Host": "evil.invalid"})[0], 403)

    def test_import_then_render_and_export_escape_html_without_inspection(self):
        document = read_json(ROOT / "examples/passive.json")
        document["records"][0]["name"] = '<img src=x onerror="alert(1)">'
        document["records"][0]["observations"]["banner"] = '<script>alert("x")</script>'
        document["records"][0]["observations"]["cipher_suite"] = "=1+1"
        with patch("tls_inspector.web.inspect", side_effect=AssertionError("Tráfico de inventario")):
            status, _, _ = self.request("POST", "/import", {"csrf": self.panel.csrf, "document": json.dumps(document)})
            self.assertEqual(status, 303)
            _, page, _ = self.request("GET", "/")
            _, json_data, _ = self.request("GET", "/export.json")
            _, csv_data, headers = self.request("GET", "/export.csv")
        self.assertNotIn('<img src=x', page)
        self.assertNotIn('<script>alert', page)
        self.assertIn("&lt;script&gt;", page)
        self.assertEqual(len(json.loads(json_data)), 2)
        self.assertIn("'=1+1", csv_data)
        self.assertIn("attachment", headers["Content-Disposition"])

    def test_single_configured_service_only_and_get_cannot_inspect(self):
        with patch("tls_inspector.web.inspect", side_effect=AssertionError("Tráfico")):
            for fields in ({"service_id": "ftp,ssh"}, {"service_id": "ftp", "ip": "8.8.8.8"}):
                self.assertEqual(self.request("POST", "/inspect", {"csrf": self.panel.csrf, **fields})[0], 400)
            self.assertEqual(self.request("GET", "/inspect")[0], 404)

    def test_inspect_uses_shared_engine_and_history_for_one_service(self):
        with running(LabService("ftp", 0)) as ftp:
            self.panel.services["ftp"]["port"] = ftp.server_address[1]
            status, _, _ = self.request("POST", "/inspect", {"csrf": self.panel.csrf, "service_id": "ftp"})
        self.assertEqual(status, 303)
        records = self.panel.history.list()
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["target"]["protocol"], "ftp")
        self.assertEqual(ftp.actions, [])

    def test_busy_panel_rejects_second_action(self):
        self.panel.action_lock.acquire()
        try:
            with patch("tls_inspector.web.inspect", side_effect=AssertionError("Tráfico")):
                status, _, _ = self.request("POST", "/inspect", {"csrf": self.panel.csrf, "service_id": "ftp"})
            self.assertEqual(status, 409)
        finally:
            self.panel.action_lock.release()

    def test_reject_external_panel_bind_before_creating_socket(self):
        with patch("socket.socket", side_effect=AssertionError("Bind externo")):
            with self.assertRaises(ValueError):
                make_panel(self.config, self.directory / "other.sqlite3", host="0.0.0.0")

    def test_manual_capture_is_passive(self):
        fields = {"csrf": self.panel.csrf, "url": "ftp://example.invalid:21/", "name": "Manual",
                  "ip": "192.0.2.50", "port": "21", "protocol": "ftp", "observed_at": "2026-12-05T15:00:00Z",
                  "source_kind": "shodan", "source_label": "Copia manual educativa", "banner": "220 Ejemplo"}
        with patch("tls_inspector.web.inspect", side_effect=AssertionError("Tráfico")):
            status, _, _ = self.request("POST", "/add", fields)
        self.assertEqual(status, 303)
        record = self.panel.history.list()[0]
        self.assertEqual(record["observations"]["banner"]["level"], "observado por la fuente")


if __name__ == "__main__":
    unittest.main()
