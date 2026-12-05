import argparse
import json
import sys
import sqlite3
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from .engine import inspect, inspect_certificate, load_service
from .passive import ROOT, import_records, read_json
from .exporting import export_csv, export_json
from .storage import History


def parser():
    cli = argparse.ArgumentParser(description="TLS Inspector 1.7 · Edición educativa · Etapas 1 y 2")
    cli.add_argument("--output", type=Path, help="Guardar array JSON UTF-8 en un archivo nuevo")
    cli.add_argument("--db", type=Path, default=Path("reports/history.sqlite3"), help="Historial SQLite local")
    commands = cli.add_subparsers(dest="command", required=True)
    imp = commands.add_parser("import", help="Importar JSON pasivo sin tráfico")
    imp.add_argument("file", type=Path)
    add = commands.add_parser("add", help="Captura manual pasiva (no conecta)")
    for field in ("url", "name", "ip", "observed-at", "source-label"):
        add.add_argument("--" + field, required=True)
    add.add_argument("--port", type=int, required=True)
    add.add_argument("--protocol", choices=("http", "https", "ssh", "ftp", "ftps"), required=True)
    add.add_argument("--source", choices=("manual", "shodan", "synthetic"), required=True)
    add.add_argument("--banner", default="")
    lab = commands.add_parser("inspect", help="Una conexión al servicio loopback permitido")
    lab.add_argument("--config", type=Path, required=True)
    lab.add_argument("--service", required=True, help="Un único identificador de configuración")
    cert = commands.add_parser("certificate", help="Leer un certificado público PEM/DER local")
    cert.add_argument("file", type=Path)
    cert.add_argument("--expected-name")
    validate = commands.add_parser("validate-report", help="Validar un informe contra el esquema local sin tráfico")
    validate.add_argument("file", type=Path)
    commands.add_parser("history", help="Leer historial sin conectar a servicios")
    export = commands.add_parser("export", help="Exportar historial completo sin tráfico")
    export.add_argument("--format", choices=("json", "csv"), required=True)
    panel = commands.add_parser("panel", help="Iniciar panel local en loopback")
    panel.add_argument("--config", type=Path, required=True)
    panel.add_argument("--host", choices=("127.0.0.1", "::1"), default="127.0.0.1")
    panel.add_argument("--port", type=int, default=8765)
    return cli


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    try:
        if args.output and args.output.exists():
            raise ValueError("La salida ya existe; elige otro archivo.")
        if args.command == "validate-report":
            Draft202012Validator(read_json(ROOT / "report.schema.json"),
                                 format_checker=FormatChecker()).validate(read_json(args.file))
            print("Informe válido según el esquema; esto no valida su contenido criptográfico.")
            return 0
        if args.command == "panel":
            from .web import serve
            serve(args.config, args.db, args.host, args.port)
            return 0
        if args.command == "import":
            results = import_records(read_json(args.file))
        elif args.command == "add":
            row = {k: getattr(args, k) for k in ("url", "name", "ip", "port", "protocol", "observed_at")}
            row["source"] = {"kind": args.source, "label": args.source_label}
            row["observations"] = {"banner": args.banner} if args.banner else {}
            results = import_records({"records": [row]})
        elif args.command == "certificate":
            results = [inspect_certificate(args.file, args.expected_name)]
        elif args.command in ("history", "export"):
            results = History(args.db).list()
        else:
            results = [inspect(load_service(args.config, args.service))]
        if args.command not in ("history", "export"):
            History(args.db).add(results)
        payload = export_csv(results) if args.command == "export" and args.format == "csv" else export_json(results)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("x", encoding="utf-8") as handle:
                handle.write(payload)
        else:
            print(payload, end="")
        return 1 if args.command not in ("history", "export") and any(r["status"] == "fallido" for r in results) else 0
    except (OSError, ValueError, ValidationError, TypeError, RecursionError, sqlite3.Error) as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
