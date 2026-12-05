"""Importación exclusivamente local. Este módulo no tiene cliente de red."""
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from jsonschema import Draft202012Validator, FormatChecker

from .model import observe, report, unknown_crypto

ROOT = Path(__file__).resolve().parent.parent


def read_json(path):
    path = Path(path)
    if path.stat().st_size > 2_000_000:
        raise ValueError("JSON demasiado grande (máximo 2 MB).")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Clave JSON duplicada: {key}")
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))


def validate_url(url, protocol):
    parsed = urlsplit(url)
    if parsed.scheme != protocol or not parsed.hostname:
        raise ValueError("La URL debe conservar su protocolo y tener un destino.")
    if parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment:
        raise ValueError("No se aceptan credenciales, consultas ni fragmentos en URL.")
    _ = parsed.port
    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        raise ValueError("URL con caracteres de control.")


def import_records(document):
    schema = read_json(ROOT / "inventory.schema.json")
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(document)
    results = []
    for row in document["records"]:
        if row["ip"] is not None:
            ipaddress.ip_address(row["ip"])
        validate_url(row["url"], row["protocol"])
        moment = None
        if row["observed_at"] is not None:
            moment = datetime.fromisoformat(row["observed_at"].replace("Z", "+00:00"))
            if moment.tzinfo is None:
                raise ValueError("La fecha debe incluir zona horaria.")
            moment = moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        source = row["source"]
        level = "sintético" if source["kind"] == "synthetic" else "observado por la fuente"
        result = report("passive", {k: row[k] for k in ("url", "name", "ip", "port", "protocol")},
                        source, moment)
        if not row["observations"]:
            result["status"] = "pendiente de evidencia"
            result["interpretation"]["scope"] = "Destino declarado por la fuente; sin observaciones del servicio. La fecha de creación es de registro local, no de medición ni sello validado."
        unknown_crypto(result)
        for field, value in row["observations"].items():
            observe(result, field, value, level, "Importación local; sin comprobación de red")
        # Un dato importado no acredita una negociación ni una validación local.
        results.append(result)
    return results
