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
from . import __version__


def parser():
    cli = argparse.ArgumentParser(description=f"TLS Inspector {__version__} · Edición educativa")
    cli.add_argument("--version", action="version", version=__version__)
    cli.add_argument("--output", type=Path, help="Guardar array JSON UTF-8 en un archivo nuevo")
    cli.add_argument("--db", type=Path, default=Path("reports/history.sqlite3"), help="Historial SQLite local")
    commands = cli.add_subparsers(dest="command", required=True)
    imp = commands.add_parser("import", help="Importar JSON pasivo sin tráfico")
    imp.add_argument("file", type=Path)
    add = commands.add_parser("add", help="Captura manual pasiva (no conecta)")
    for field in ("url", "name", "ip", "observed-at", "source-label"):
        add.add_argument("--" + field, required=True)
    add.add_argument("--port", type=int, required=True)
    add.add_argument("--protocol", choices=("http", "https", "ssh", "ftp", "ftps", "smtp", "imap"), required=True)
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
    commands.add_parser("about", help="Versión, capacidades y glosario")
    export = commands.add_parser("export", help="Exportar historial completo sin tráfico")
    export.add_argument("--format", choices=("json", "csv", "zip", "cbom"), required=True)
    export.add_argument("--session", help="UUID de una sola sesión")
    verify = commands.add_parser("verify-zip", help="Verificar integridad de un ZIP local")
    verify.add_argument("file", type=Path)
    diff = commands.add_parser("compare", help="Comparar dos UUID del historial sin tráfico")
    diff.add_argument("before")
    diff.add_argument("after")
    evidence = commands.add_parser("evidence", help="Leer estructura de evidencia local sin consultas")
    evidence.add_argument("kind", choices=("dnssec", "ocsp", "crl", "pcap", "timestamp"))
    evidence.add_argument("file", type=Path)
    pqc = commands.add_parser("pqc-import", help="Interpretar evidencia TLS estructurada aportada por la fuente")
    pqc.add_argument("file", type=Path)
    demo = commands.add_parser("scenario", help="Crear un caso PQC sintético, sin conexiones")
    demo.add_argument("profile", choices=("clasico", "hibrido", "pqc"))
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
        if args.command == "about":
            from .about import diagnostics
            payload = export_json(diagnostics())
        elif args.command == "verify-zip":
            from .bundles import verify_zip
            if args.file.stat().st_size > 25_000_000:
                raise ValueError("ZIP demasiado grande.")
            payload = export_json(verify_zip(args.file.read_bytes()))
        elif args.command == "compare":
            from .comparison import compare
            history = History(args.db)
            payload = export_json(compare(history.get(args.before), history.get(args.after)))
        else:
            payload = None
        if payload is not None:
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                with args.output.open("x", encoding="utf-8") as handle:
                    handle.write(payload)
            else:
                print(payload, end="")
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
        elif args.command == "evidence":
            from .local_evidence import read_evidence, MAX_SIZE
            if args.file.stat().st_size > MAX_SIZE:
                raise ValueError("Archivo demasiado grande.")
            results = [read_evidence(args.kind, args.file.read_bytes(), args.file.name)]
        elif args.command == "pqc-import":
            from .pqc import import_pqc
            results = [import_pqc(read_json(args.file))]
        elif args.command == "scenario":
            from .pqc import import_pqc, scenario
            results = [import_pqc(scenario(args.profile))]
        elif args.command in ("history", "export"):
            results = History(args.db).list()
            if args.command == "export" and args.session:
                results = [History(args.db).get(args.session)]
        else:
            results = [inspect(load_service(args.config, args.service))]
        if args.command not in ("history", "export"):
            History(args.db).add(results)
        payload = export_csv(results) if args.command == "export" and args.format == "csv" else export_json(results)
        if args.command == "export" and args.format == "cbom":
            from .cbom import make_cbom
            payload = export_json(make_cbom(results))
        if args.command == "export" and args.format == "zip":
            from .bundles import make_zip
            if not args.output:
                raise ValueError("La exportación ZIP requiere --output.")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            with args.output.open("xb") as handle:
                handle.write(make_zip(results))
            return 0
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
