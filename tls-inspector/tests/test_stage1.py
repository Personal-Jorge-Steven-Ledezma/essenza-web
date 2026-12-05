import copy
import tempfile
import threading
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from tls_inspector.__main__ import main
from tls_inspector.certificates import parse_certificate
from tls_inspector.engine import inspect, inspect_certificate, load_service, validate_service
from tls_inspector.lab import make_lab, make_server
from tls_inspector.passive import ROOT, import_records, read_json


def value(result, name):
    return result["observations"][name]["value"]


@contextmanager
def running_server(directory=None, key_type="rsa", sni_names=None):
    with make_server(0, directory, key_type) as server:
        if sni_names is not None:
            server.socket.context.set_servername_callback(lambda sock, name, context: sni_names.append(name))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join(timeout=5)


class Stage1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.temp.name)
        make_lab(cls.directory)
        cls.report_validator = Draft202012Validator(read_json(ROOT / "report.schema.json"),
                                                    format_checker=FormatChecker())

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def tls_service(self, port, name="lab.test", ca="ca.pem"):
        return {"ip": "127.0.0.1", "port": port, "protocol": "https", "expected_name": name,
                "ca_file": str(self.directory / ca)}

    def test_http_stays_http_and_does_not_follow_redirect(self):
        with running_server() as port, patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
            result = inspect({"ip": "127.0.0.1", "port": port, "protocol": "http"})
        self.assertEqual(result["status"], "completo")
        self.assertFalse(value(result, "tls_present"))
        self.assertEqual(value(result, "http_status"), 302)
        self.assertEqual(value(result, "http_location"), "https://example.invalid/no-visitar")
        self.assertIsNone(value(result, "tls_version"))
        self.assertEqual(result["target"]["protocol"], "http")
        self.report_validator.validate([result])

    def test_valid_tls_separates_trust_name_key_and_issuer_signature(self):
        with running_server(self.directory) as port, patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
            result = inspect(self.tls_service(port))
        self.assertEqual(result["status"], "completo")
        self.assertEqual(value(result, "chain_trust")["status"], "validada")
        self.assertEqual(value(result, "name_match")["status"], "coincide")
        cert = value(result, "certificate")
        self.assertEqual(cert["public_key"], {"type": "RSA", "size_bits": 2048, "curve": None})
        # RSA leaf firmado por CA EC: las dos propiedades deben ser distintas.
        self.assertEqual(cert["signature"]["oid"], "1.2.840.10045.4.3.2")
        original = parse_certificate((self.directory / "rsa.pem").read_bytes())
        self.assertEqual(cert["sha256"], original.fingerprint(hashes.SHA256()).hex())
        self.assertIsNone(value(result, "key_exchange_group"))
        self.assertIsNone(value(result, "handshake_signature"))
        self.assertEqual(result["interpretation"]["key_exchange"], "no observado")
        self.report_validator.validate([result])

    def test_wrong_name_is_failure_with_trusted_chain(self):
        with running_server(self.directory) as port:
            result = inspect(self.tls_service(port, name="otro.test"))
        self.assertEqual(result["status"], "fallido")
        self.assertEqual(value(result, "chain_trust")["status"], "validada")
        self.assertEqual(value(result, "name_match")["status"], "no coincide")
        self.assertNotIn("http_status", result["observations"])

    def test_untrusted_ca_fails_without_unverified_retry(self):
        from tls_inspector.engine import connect_loopback
        with running_server(self.directory) as port, patch("tls_inspector.engine.connect_loopback", wraps=connect_loopback) as connect:
            result = inspect(self.tls_service(port, ca="other-ca.pem"))
        self.assertEqual(connect.call_count, 1)
        self.assertEqual(result["status"], "fallido")
        self.assertEqual(value(result, "chain_trust")["status"], "fallida")
        self.assertIn("verify_code", value(result, "chain_trust"))
        self.assertEqual(value(result, "name_match")["status"], "no observado")
        self.assertIsNone(value(result, "certificate"))

    def test_ecdsa_key_is_not_session_exchange(self):
        with running_server(self.directory, "ecdsa") as port:
            result = inspect(self.tls_service(port))
        self.assertEqual(result["status"], "completo")
        self.assertEqual(value(result, "certificate")["public_key"]["type"], "EC")
        self.assertEqual(value(result, "certificate")["public_key"]["size_bits"], 256)
        self.assertIsNone(value(result, "key_exchange_group"))

    def test_offline_certificate_name_does_not_validate_chain(self):
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            result = inspect_certificate(self.directory / "rsa.pem", "127.0.0.1")
        self.assertEqual(value(result, "name_match")["status"], "coincide")
        self.assertEqual(value(result, "chain_trust")["status"], "no validada")
        self.assertIsNone(value(result, "tls_version"))

    def test_passive_import_has_zero_network_and_synthetic_labels(self):
        with patch("socket.socket", side_effect=AssertionError("Tráfico")), patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
            results = import_records(read_json(ROOT / "examples/passive.json"))
        self.report_validator.validate(results)
        self.assertEqual(results[0]["observed_at_utc"], "2026-12-05T15:00:00Z")
        self.assertEqual(results[0]["observations"]["key_exchange_group"]["level"], "sintético")
        self.assertEqual(results[0]["interpretation"]["key_exchange"], "no observado")
        self.assertEqual(results[1]["target"]["protocol"], "http")

    def test_shodan_is_source_observation_never_local_negotiation(self):
        document = read_json(ROOT / "examples/passive.json")
        document["records"][0]["source"] = {"kind": "shodan", "label": "Copia manual de práctica"}
        result = import_records(document)[0]
        for field in ("tls_version", "cipher_suite", "key_exchange_group"):
            self.assertEqual(result["observations"][field]["level"], "observado por la fuente")
        self.assertEqual(result["interpretation"]["authentication"], "no observado")

    def test_blocks_external_ranges_lists_names_and_unlisted_ports(self):
        for ip in ("8.8.8.8", "192.0.2.1", "127.0.0.2", "localhost", "127.0.0.1/32", "::ffff:127.0.0.1", ["127.0.0.1"], "127.0.0.1,::1"):
            with self.subTest(ip=ip), patch("socket.socket", side_effect=AssertionError("Tráfico")):
                with self.assertRaises(ValueError):
                    inspect({"ip": ip, "port": 8080, "protocol": "http"})
        for port in (True, 0, 65536, [80, 443], "80-90"):
            with self.subTest(port=port), self.assertRaises(ValueError):
                validate_service({"ip": "127.0.0.1", "port": port, "protocol": "http"})
        with self.assertRaises(ValueError):
            load_service(ROOT / "examples/config.json", "no-permitido")
        validate_service({"ip": "::1", "port": 8080, "protocol": "http"})

    def test_rejects_secrets_extra_fields_and_unzoned_time(self):
        original = read_json(ROOT / "examples/passive.json")
        cases = [("url", "https://user:password@example.invalid/"),
                 ("url", "https://example.invalid/?token=secret"),
                 ("observed_at", "2026-12-05T10:00:00"),
                 ("password", "secret")]
        for key, val in cases:
            document = copy.deepcopy(original)
            document["records"][0][key] = val
            with self.subTest(field=key), self.assertRaises((ValueError, ValidationError)):
                import_records(document)

    def test_cli_import_and_existing_output(self):
        output = self.directory / "import-report.json"
        with patch("socket.socket", side_effect=AssertionError("Tráfico")):
            self.assertEqual(main(["--db", str(self.directory / "history.sqlite3"), "--output", str(output), "import", str(ROOT / "examples/passive.json")]), 0)
        self.report_validator.validate(read_json(output))
        with patch("sys.stderr"):
            self.assertEqual(main(["--output", str(output), "import", str(ROOT / "examples/passive.json")]), 2)

    def test_sni_is_used_without_changing_loopback_target(self):
        from tls_inspector.engine import connect_loopback
        names = []
        with running_server(self.directory, sni_names=names) as port, patch("tls_inspector.engine.connect_loopback", wraps=connect_loopback) as connect:
            result = inspect(self.tls_service(port))
        self.assertEqual(connect.call_args.args[0]["ip"], "127.0.0.1")
        self.assertEqual(value(result, "name_match")["expected_name"], "lab.test")
        self.assertEqual(names, ["lab.test"])


if __name__ == "__main__":
    unittest.main()
