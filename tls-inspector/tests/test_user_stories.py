import base64
import copy
import hashlib
import http.client
import importlib.util
import io
import json
import socket
import struct
import tempfile
import threading
import time
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import NameOID
from jsonschema import ValidationError

import test_stage2 as fixtures
from tls_inspector import __version__
from tls_inspector.__main__ import main
from tls_inspector.bundles import make_zip, verify_zip
from tls_inspector.cbom import make_cbom, validator
from tls_inspector.comparison import compare
from tls_inspector.engine import inspect
from tls_inspector.lab import make_lab
from tls_inspector.lab_services import LabService
from tls_inspector.local_evidence import read_evidence
from tls_inspector.managed_lab import start_lab
from tls_inspector.passive import ROOT, import_records, read_json
from tls_inspector.pqc import import_pqc, scenario, mosca
from tls_inspector.runtime import Inspection, Runtime
from tls_inspector.storage import History
from tls_inspector.web import make_panel


class BundleTests(unittest.TestCase):
    def setUp(self):
        self.records = import_records(read_json(ROOT / "examples/passive.json"))

    def test_bundle_roundtrip_without_network_and_no_private_material(self):
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            package = make_zip(self.records)
            result = verify_zip(package)
        self.assertEqual(result["sessions"], 2)
        self.assertEqual(result["authenticity"], "no verificada")
        with zipfile.ZipFile(io.BytesIO(package)) as archive:
            self.assertFalse(any(name.endswith(".key") for name in archive.namelist()))
            self.assertTrue(any(name.endswith("cbom.json") for name in archive.namelist()))

    def test_modified_or_unmanifested_member_is_rejected(self):
        package = make_zip(self.records[:1])
        with zipfile.ZipFile(io.BytesIO(package)) as original:
            members = {name: original.read(name) for name in original.namelist()}
        for changed in ("result", "extra"):
            values = dict(members)
            if changed == "result":
                name = next(k for k in values if k.endswith("resultado.json"))
                values[name] = b"modified"
            else:
                values[self.records[0]["id"] + "/extra.txt"] = b"extra"
            target = io.BytesIO()
            with zipfile.ZipFile(target, "w") as archive:
                for name, data in values.items():
                    archive.writestr(name, data)
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                verify_zip(target.getvalue())

    def test_zip_path_traversal_and_malformed_zip_rejected(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("../private.key", "content")
        for data in (stream.getvalue(), b"not zip"):
            with self.assertRaises(ValueError):
                verify_zip(data)

    def test_cbom_conforms_and_retains_source_without_complete_inventory_claim(self):
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            bom = make_cbom(self.records)
            validator().validate(bom)
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertTrue(bom["components"])
        self.assertIn("sint", json.dumps(bom))
        invalid = copy.deepcopy(bom)
        invalid["invented"] = True
        with self.assertRaises(ValidationError):
            validator().validate(invalid)

    def test_absent_certificate_is_declared_not_regenerated(self):
        package = make_zip(self.records[:1], ["certificate", "json"])
        with zipfile.ZipFile(io.BytesIO(package)) as archive:
            self.assertFalse(any(name.endswith("certificado.pem") for name in archive.namelist()))
            name = next(k for k in archive.namelist() if k.endswith("disponibilidad.json"))
            self.assertEqual(json.loads(archive.read(name))["certificate"], "no conservado")

    def test_comparison_distinguishes_missing_and_mismatched_context(self):
        before = self.records[0]
        after = copy.deepcopy(before)
        after["target"]["ip"] = "192.0.2.99"
        after["observations"]["cipher_suite"]["value"] = None
        comparison = compare(before, after)
        self.assertFalse(comparison["comparable_context"])
        self.assertIn("dato ausente", comparison["changes"][0]["meaning"])

    def test_storage_writes_public_session_folder_and_keeps_preferences(self):
        with tempfile.TemporaryDirectory() as temporary:
            history = History(Path(temporary) / "history.sqlite3")
            history.add(self.records)
            session = Path(temporary) / "sessions" / self.records[0]["id"]
            self.assertTrue((session / "MANIFIESTO-SHA256.txt").exists())
            self.assertEqual(history.get(self.records[0]["id"]), self.records[0])
            history.preference(["json", "certificate"])
            self.assertEqual(History(history.path).preference(), ["json", "certificate"])
            with self.assertRaises(ValueError):
                history.preference([])


class PQCTests(unittest.TestCase):
    def test_hybrid_exchange_with_classic_authentication_stays_synthetic(self):
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            result = import_pqc(scenario("hibrido"))
        self.assertEqual(result["interpretation"]["key_exchange"], "sintético: híbrido")
        self.assertIn("clásico", result["interpretation"]["authentication"])
        self.assertEqual(result["observations"]["key_exchange_group"]["level"], "sintético")

    def test_offered_retry_and_similar_name_never_become_final_hybrid(self):
        for stage, name in (("client_hello_offered", "X25519MLKEM768"), ("hello_retry_request", "X25519MLKEM768"), ("server_hello_final", "X25519MLKEM768-impostor")):
            document = scenario("hibrido")
            document["events"][0].update(stage=stage, name=name)
            self.assertEqual(import_pqc(document)["interpretation"]["key_exchange"], "no observado")

    def test_source_evidence_is_not_local_negotiation(self):
        document = scenario("hibrido")
        document["record"]["source"] = {"kind": "shodan", "label": "Copia de práctica"}
        result = import_pqc(document)
        self.assertEqual(result["observations"]["key_exchange_group"]["level"], "observado por la fuente")
        self.assertEqual(result["interpretation"]["key_exchange"], "según fuente: híbrido")

    def test_multiple_final_selections_rejected(self):
        document = scenario("hibrido")
        document["events"].append(document["events"][0])
        with self.assertRaises(ValueError):
            import_pqc(document)

    def test_mosca_explicit_hypothesis_and_nonfinite_inputs(self):
        self.assertTrue(mosca(10, 5, 12)["condition_x_plus_y_gt_z"])
        self.assertFalse(mosca(1, 2, 4)["condition_x_plus_y_gt_z"])
        for invalid in ("nan", "inf", -1):
            with self.assertRaises(ValueError):
                mosca(invalid, 1, 2)


class LocalEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = ec.generate_private_key(ec.SECP256R1())
        cls.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CA educativa")])
        cls.now = datetime.now(timezone.utc)
        cls.cert = (x509.CertificateBuilder().subject_name(cls.name).issuer_name(cls.name).public_key(cls.key.public_key())
                    .serial_number(1).not_valid_before(cls.now-timedelta(days=1)).not_valid_after(cls.now+timedelta(days=1)).sign(cls.key, hashes.SHA256()))

    def test_crl_is_available_not_verified(self):
        crl = x509.CertificateRevocationListBuilder().issuer_name(self.name).last_update(self.now).next_update(self.now+timedelta(days=1)).sign(self.key, hashes.SHA256())
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            result = read_evidence("crl", crl.public_bytes(serialization.Encoding.DER))
        summary = result["observations"]["crl_summary"]["value"]
        self.assertEqual(summary["cryptographic_validation"], "no implementada")

    def test_ocsp_declared_good_is_not_a_verified_status(self):
        response = (ocsp.OCSPResponseBuilder().add_response(self.cert, self.cert, hashes.SHA1(), ocsp.OCSPCertStatus.GOOD,
                    self.now, self.now+timedelta(hours=1), None, None).responder_id(ocsp.OCSPResponderEncoding.HASH, self.cert).sign(self.key, hashes.SHA256()))
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            result = read_evidence("ocsp", response.public_bytes(serialization.Encoding.DER))
        summary = result["observations"]["ocsp_summary"]["value"]
        self.assertEqual(summary["responses"][0]["declared_certificate_status"], "GOOD")
        self.assertEqual(summary["cryptographic_validation"], "no implementada")

    def test_dnssec_presence_without_chain_and_include_rejected(self):
        data = b"$ORIGIN example.test.\n@ 3600 IN DNSKEY 257 3 8 AwEAAQ==\n"
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            result = read_evidence("dnssec", data)
        self.assertTrue(result["observations"]["dnssec_summary"]["value"]["record_present"])
        with self.assertRaises(ValueError):
            read_evidence("dnssec", b"$INCLUDE /etc/passwd\n")

    def test_pcap_summary_reads_file_without_capture(self):
        payload = b"\0"*14
        data = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1, 0, len(payload), len(payload)) + payload
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            result = read_evidence("pcap", data)
        self.assertEqual(result["observations"]["pcap_summary"]["value"]["packet_count"], 1)
        self.assertEqual(result["observations"]["pcap_summary"]["value"]["tls_group"], "no observado")

    def test_timestamp_rejection_is_not_a_valid_seal(self):
        from pyasn1.codec.der.encoder import encode
        from pyasn1_modules import rfc3161
        response = rfc3161.TimeStampResp()
        response["status"]["status"] = 2
        result = read_evidence("timestamp", encode(response))
        value = result["observations"]["timestamp_summary"]["value"]
        self.assertEqual(value["response_status"], 2)
        self.assertIn("no implementada", value["timestamp_validation"])

    def test_malformed_files_fail_instead_of_claiming_availability(self):
        for kind in ("crl", "ocsp", "pcap", "timestamp", "dnssec"):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                read_evidence(kind, b"not-valid-file")


class MailTests(unittest.TestCase):
    setUpClass = classmethod(fixtures.ProtocolTests.setUpClass.__func__)
    tearDownClass = classmethod(fixtures.ProtocolTests.tearDownClass.__func__)
    def test_smtp_starttls_without_login_or_message(self):
        with fixtures.running(LabService("smtp", 0, self.directory)) as server:
            service = {"ip": "127.0.0.1", "port": server.server_address[1], "protocol": "smtp", "expected_name": "lab.test", "ca_file": str(self.directory/"ca.pem")}
            with patch("socket.getfqdn", side_effect=AssertionError("DNS local no solicitado")), patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
                result = inspect(service)
        self.assertEqual(result["status"], "completo", result["errors"])
        self.assertEqual(server.actions, ["ehlo lab.test", "STARTTLS"])
        self.assertTrue(result["observations"]["tls_present"]["value"])

    def test_imap_starttls_without_login(self):
        with fixtures.running(LabService("imap", 0, self.directory)) as server:
            service = {"ip": "127.0.0.1", "port": server.server_address[1], "protocol": "imap", "expected_name": "lab.test", "ca_file": str(self.directory/"ca.pem")}
            result = inspect(service)
        self.assertEqual(result["status"], "completo", result["errors"])
        self.assertTrue(any(cmd.endswith(" STARTTLS") for cmd in server.actions))
        self.assertFalse(any("LOGIN" in cmd or "AUTHENTICATE" in cmd for cmd in server.actions))


class PanelHistoryTests(unittest.TestCase):
    setUp = fixtures.PanelTests.setUp
    tearDown = fixtures.PanelTests.tearDown

    def req(self, method, path, form=None):
        headers = {}
        body = None
        if form is not None:
            body = urlencode({"csrf": self.panel.csrf, **form})
            headers = {"Content-Type": "application/x-www-form-urlencoded", "Origin": self.panel.origin}
        conn = http.client.HTTPConnection("127.0.0.1", self.panel.server_port, timeout=5)
        try:
            conn.request(method, path, body, headers)
            res = conn.getresponse()
            return res.status, res.read(), dict(res.getheaders())
        finally:
            conn.close()

    def test_about_version_and_new_routes(self):
        status, data, _ = self.req("GET", "/about.json")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data)["version"], __version__)
        self.assertEqual(self.req("GET", "/guides")[0], 200)
        self.assertEqual(self.req("GET", "/export.cbom.json")[0], 200)
        page = self.req("GET", "/")[1].decode()
        self.assertIn("Cerrar TLS Inspector", page)
        self.assertIn("Acerca de TLS Inspector " + __version__, page)

    def test_scenario_bundle_compare_and_preferences_through_http(self):
        self.assertEqual(self.req("POST", "/scenario", {"profile": "hibrido"})[0], 303)
        record = self.panel.history.list()[0]
        status, package, _ = self.req("POST", "/bundle", {"report_id": record["id"], "category_json": "1"})
        self.assertEqual(status, 200)
        self.assertEqual(verify_zip(package)["sessions"], 1)
        self.assertEqual(self.panel.history.preference(), ["json"])
        self.assertEqual(self.req("POST", "/compare", {"before": record["id"], "after": record["id"]})[0], 200)
        self.assertEqual(self.req("POST", "/verify-zip", {"data": base64.b64encode(package).decode()})[0], 200)
        self.assertEqual(self.req("POST", "/verify-zip", {"data": "ZmFrZQ=="})[0], 400)

    def test_shutdown_closes_only_owned_panel_and_preserves_history(self):
        self.panel.history.add(import_records(read_json(ROOT / "examples/passive.json")))
        with fixtures.running(LabService("ftp", 0)) as unrelated:
            self.assertEqual(self.req("POST", "/shutdown", {})[0], 200)
            deadline = time.monotonic() + 5
            while self.panel.socket.fileno() >= 0 and time.monotonic() < deadline:
                time.sleep(.02)
            self.assertEqual(self.panel.socket.fileno(), -1)
            self.assertEqual(len(self.panel.history.list()), 2)
            with socket.create_connection(("127.0.0.1", unrelated.server_address[1]), timeout=2) as client:
                self.assertIn(b"220", client.recv(100))

    def test_occupied_panel_port_is_rejected(self):
        with self.assertRaises(OSError):
            make_panel(self.config, self.directory/"other.sqlite3", port=self.panel.server_port)

    def test_tabbed_form_keeps_destination_fields_readonly(self):
        from html.parser import HTMLParser
        class Tags(HTMLParser):
            def __init__(self):
                super().__init__()
                self.tags = []
            def handle_starttag(self, tag, attrs):
                self.tags.append((tag, dict(attrs)))
        with patch("tls_inspector.web.inspect", side_effect=AssertionError("Inspección automática")):
            status, content, _ = self.req("GET", "/")
        parser = Tags()
        parser.feed(content.decode())
        self.assertEqual(status, 200)
        tabs = [attrs for tag, attrs in parser.tags if attrs.get("role") == "tab"]
        panels = [attrs["id"] for tag, attrs in parser.tags if attrs.get("role") == "tabpanel"]
        self.assertEqual(len(tabs), 7)
        self.assertEqual({tab["aria-controls"] for tab in tabs}, set(panels))
        for identifier in ("scan-target", "scan-protocol", "scan-port", "scan-sni"):
            field = next(attrs for tag, attrs in parser.tags if attrs.get("id") == identifier)
            self.assertIn("readonly", field)
            self.assertNotIn("name", field)

    def test_operator_and_export_choices_persist_without_changing_destination(self):
        with fixtures.running(LabService("ftp", 0)) as ftp:
            self.panel.services["ftp"]["port"] = ftp.server_address[1]
            status, _, _ = self.req("POST", "/inspect", {"service_id": "ftp", "operator": "Ana <docente>", "export_preferences": "1", "category_json": "1"})
        self.assertEqual(status, 303)
        record = self.panel.history.list()[0]
        self.assertEqual(record["observations"]["operator"]["value"], "Ana <docente>")
        self.assertEqual(record["observations"]["operator"]["source"]["kind"], "manual")
        self.assertEqual(self.panel.history.preference(), ["json"])
        self.assertEqual(record["target"]["ip"], "127.0.0.1")
        self.assertEqual(ftp.actions, [])
        page = self.req("GET", "/")[1].decode()
        self.assertIn("&lt;docente&gt;", page)

    def test_invalid_inspection_metadata_and_export_selection_do_not_connect(self):
        with patch("tls_inspector.web.inspect", side_effect=AssertionError("Tráfico")):
            for fields in ({"service_id": "ftp", "target": "https://example.invalid"},
                           {"service_id": "ftp", "operator": "x" * 81},
                           {"service_id": "ftp", "operator": "Ana\nDocente"},
                           {"service_id": "ftp", "export_preferences": "1"},
                           {"service_id": "ftp", "category_json": "invalid"}):
                with self.subTest(fields=list(fields)):
                    self.assertEqual(self.req("POST", "/inspect", fields)[0], 400)

    def test_preferences_action_changes_exports_without_inspection(self):
        with patch("tls_inspector.web.inspect", side_effect=AssertionError("Tráfico")):
            status, _, headers = self.req("POST", "/preferences", {"category_json": "1", "category_certificate": "1"})
        self.assertEqual(status, 303)
        self.assertEqual(headers["Location"], "/#configuracion")
        self.assertEqual(set(self.panel.history.preference()), {"json", "certificate"})


class LifecycleAndInstallerTests(unittest.TestCase):
    def test_deadline_closes_owned_socket(self):
        left, right = socket.socketpair()
        session = Inspection(seconds=.05)
        session.attach(left)
        session.timer.start()
        try:
            self.assertEqual(right.recv(1), b"")
            self.assertTrue(session.cancelled)
        finally:
            session.timer.cancel()
            left.close()
            right.close()

    def test_managed_lab_starts_one_and_stops_only_its_resources(self):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        runtime = Runtime()
        services = {"http-local": {"ip": "127.0.0.1", "port": port, "protocol": "http"}}
        with tempfile.TemporaryDirectory() as temporary:
            try:
                start_lab(runtime, services, "http-local", temporary)
                with self.assertRaises(ValueError):
                    start_lab(runtime, services, "http-local", temporary)
                result = inspect(services["http-local"], runtime=runtime)
                self.assertEqual(result["status"], "completo")
            finally:
                runtime.stop()
        self.assertFalse(runtime.labs)
        with self.assertRaises(ValueError):
            inspect(services["http-local"], runtime=runtime)

    def test_installer_preparation_preserves_database_across_updates(self):
        spec = importlib.util.spec_from_file_location("tls_install", ROOT/"scripts/install.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temporary:
            source, prefix = Path(temporary)/"source", Path(temporary)/"installed"
            source.mkdir()
            (source/"README.md").write_text("v1")
            history = History(source/"reports/history.sqlite3")
            history.add(import_records(read_json(ROOT/"examples/passive.json")))
            module.prepare(prefix, source)
            self.assertEqual(len(History(prefix/"data/history.sqlite3").list()), 2)
            (source/"README.md").write_text("v2")
            module.prepare(prefix, source)
            self.assertEqual((prefix/"app/README.md").read_text(), "v2")
            self.assertEqual((prefix/"previous-app/README.md").read_text(), "v1")
            self.assertEqual(len(History(prefix/"data/history.sqlite3").list()), 2)


if __name__ == "__main__":
    unittest.main()
