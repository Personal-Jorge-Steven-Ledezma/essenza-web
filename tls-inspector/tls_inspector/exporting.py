"""CSV largo: una fila por campo observado, con procedencia completa."""
import csv
import io
import json
import unicodedata


def safe_cell(value):
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)
    significant = text
    while significant and (significant[0].isspace() or unicodedata.category(significant[0])[0] in ("C", "Z")):
        significant = significant[1:]
    if significant.startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def export_json(reports):
    return json.dumps(reports, ensure_ascii=True, indent=2, allow_nan=False) + "\n"


def export_csv(reports):
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\r\n", quoting=csv.QUOTE_ALL)
    writer.writerow(["report_id", "mode", "status", "errors", "key_exchange", "authentication", "created_at_utc", "observed_at_utc", "target", "protocol", "source", "field", "value", "evidence_level", "method"])
    for result in reports:
        for field, evidence in result["observations"].items():
            cells = [result["id"], result["mode"], result["status"], result["errors"],
                     result["interpretation"]["key_exchange"], result["interpretation"]["authentication"],
                     result["created_at_utc"], evidence["observed_at_utc"],
                     evidence["target"], result["target"].get("protocol", ""), evidence["source"],
                     field, evidence["value"], evidence["level"], evidence["method"]]
            writer.writerow([safe_cell(c) for c in cells])
    return output.getvalue()
