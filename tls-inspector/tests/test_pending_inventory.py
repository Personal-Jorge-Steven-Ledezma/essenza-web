import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from tls_inspector.__main__ import main
from tls_inspector.exporting import export_csv
from tls_inspector.model import report
from tls_inspector.passive import ROOT, import_records, read_json
from tls_inspector.storage import History
from tls_inspector.web import render_page


class PendingInventoryTests(unittest.TestCase):
    def setUp(self):
        self.document = read_json(ROOT / "examples/colombia-targets.json")
        self.validator = Draft202012Validator(read_json(ROOT / "report.schema.json"), format_checker=FormatChecker())

    def test_user_urls_are_preserved_and_import_without_dns_or_sockets(self):
        urls = (ROOT / "examples/colombia-urls.txt").read_text().splitlines()
        self.assertEqual(len(urls), 54)
        self.assertEqual(len(set(urls)), 54)
        self.assertEqual([r["url"] for r in self.document["records"]], urls)
        for url in ("https://ecciold.ecci.edu.co/", "https://repository.eia.edu.co/", "https://virtual.fuac.edu.co/", "https://banco.itau.co/"):
            self.assertIn(url, urls)
        with patch("socket.socket", side_effect=AssertionError("Tráfico")), patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
            results = import_records(self.document)
        self.validator.validate(results)
        for result in results:
            self.assertEqual(result["status"], "pendiente de evidencia")
            self.assertIsNone(result["target"]["ip"])
            self.assertIsNone(result["observed_at_utc"])
            self.assertIsNotNone(result["created_at_utc"])
            for evidence in result["observations"].values():
                self.assertIsNone(evidence["value"])
                self.assertIsNone(evidence["observed_at_utc"])
                self.assertEqual(evidence["level"], "no observado")

    def test_undated_record_cannot_claim_observations(self):
        self.document["records"][0]["observations"] = {"tls_version": "TLSv1.3"}
        with self.assertRaises(ValidationError):
            import_records(self.document)

    def test_no_measurement_timestamp_is_fabricated_from_import_time(self):
        pending = report("passive", {}, {"kind": "manual", "label": "Listado"}, observed_at=None)
        actual = report("lab", {}, {"kind": "lab", "label": "Conexión"})
        self.assertIsNone(pending["observed_at_utc"])
        self.assertIsNotNone(actual["observed_at_utc"])
        self.assertIsNotNone(pending["created_at_utc"])

    def test_report_schema_rejects_verified_data_with_unknown_observation_date(self):
        result = import_records(self.document)[0]
        result["observations"]["tls_version"]["value"] = "TLSv1.3"
        with self.assertRaises(ValidationError):
            self.validator.validate([result])

    def test_import_cli_persists_pending_history_and_panel_shows_missing_date(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            database, output = directory / "history.sqlite3", directory / "pending.json"
            with patch("socket.socket", side_effect=AssertionError("Tráfico")), patch("socket.getaddrinfo", side_effect=AssertionError("DNS")):
                self.assertEqual(main(["--db", str(database), "--output", str(output), "import", str(ROOT / "examples/colombia-targets.json")]), 0)
                history = History(database)
                results = history.list()
                page = render_page({}, history, "token-de-prueba")
            self.assertEqual(len(results), 54)
            self.validator.validate(read_json(output))
            self.assertIn("pendiente de evidencia", page)
            self.assertIn("fecha de observación no aportada", page)
            self.assertNotIn('href="https://www.avvillas.com.co', page)
            self.assertIn("pendiente de evidencia", export_csv(results))

    def test_unknown_ip_does_not_prevent_a_dated_source_observation(self):
        document = copy.deepcopy(self.document)
        document["records"] = document["records"][:1]
        row = document["records"][0]
        row["observed_at"] = "2026-12-05T15:00:00Z"
        row["observations"] = {"http_status": 200}
        result = import_records(document)[0]
        self.assertIsNone(result["target"]["ip"])
        self.assertEqual(result["observations"]["http_status"]["level"], "observado por la fuente")
        self.assertEqual(result["status"], "completo")


if __name__ == "__main__":
    unittest.main()
