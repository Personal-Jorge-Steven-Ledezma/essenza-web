"""Paquetes de evidencia pública y verificación de integridad, sin extracción."""
import hashlib
import html
import io
import json
import re
import zipfile
from pathlib import PurePosixPath

from . import __version__
from .exporting import export_csv, export_json

CATEGORIES = ("json", "csv", "html", "certificate", "cbom")


def files_for(result, categories=None):
    chosen = set(CATEGORIES if categories is None else categories)
    if not chosen or chosen - set(CATEGORIES):
        raise ValueError("Selecciona al menos una categoría de evidencia disponible.")
    data = {}
    if "json" in chosen:
        data["resultado.json"] = export_json([result]).encode("utf-8")
    if "csv" in chosen:
        data["inventario.csv"] = export_csv([result]).encode("utf-8-sig")
    if "html" in chosen:
        body = html.escape(export_json([result]))
        page = f'<!doctype html><html lang="es"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'"><title>TLS Inspector {__version__}</title><h1>Evidencia educativa · {__version__}</h1><p>Integridad local; sin certificación de origen ni sello validado.</p><pre>{body}</pre></html>'
        data["informe.html"] = page.encode("utf-8")
    if "cbom" in chosen:
        from .cbom import make_cbom
        data["cbom.json"] = export_json(make_cbom([result])).encode("utf-8")
    pem = result["observations"].get("certificate_pem", {}).get("value")
    if "certificate" in chosen and pem:
        if not isinstance(pem, str) or "PRIVATE KEY" in pem:
            raise ValueError("El paquete no admite claves privadas.")
        from .certificates import parse_certificate
        from cryptography.hazmat.primitives.serialization import Encoding
        data["certificado.pem"] = parse_certificate(pem.encode("ascii")).public_bytes(Encoding.PEM)
    data["disponibilidad.json"] = json.dumps({
        "selected": sorted(chosen), "certificate": "disponible" if pem else "no conservado",
        "chain": "no conservada", "packet_capture": "no conservada",
        "revocation": "no verificada", "timestamp": "sin sello validado",
        "note": "Exportación de datos originales conservados; no reconecta al destino. No incluye claves privadas."},
        ensure_ascii=False, indent=2).encode("utf-8")
    data["MANIFIESTO-SHA256.txt"] = "".join(f"{hashlib.sha256(content).hexdigest()}  {name}\n" for name, content in sorted(data.items())).encode("ascii")
    return data


def make_zip(records, categories=None):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for result in records:
            from uuid import UUID
            prefix = str(UUID(result["id"]))
            for name, content in files_for(result, categories).items():
                archive.writestr(f"{prefix}/{name}", content)
    return output.getvalue()


def verify_zip(data):
    try:
        return _verify_zip(data)
    except (zipfile.BadZipFile, UnicodeError, RuntimeError, KeyError) as exc:
        raise ValueError("Paquete ZIP inválido o ilegible.") from exc


def _verify_zip(data):
    if len(data) > 25_000_000:
        raise ValueError("ZIP demasiado grande.")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        names = [item.filename for item in entries]
        if len(names) != len(set(names)) or not names or len(names) > 10000:
            raise ValueError("ZIP vacío, duplicado o demasiado extenso.")
        if sum(item.file_size for item in entries) > 50_000_000:
            raise ValueError("Contenido descomprimido demasiado grande.")
        for name in names:
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name or len(path.parts) != 2:
                raise ValueError("Ruta no permitida en evidencia.")
        checked = set()
        manifests = [name for name in names if name.endswith("/MANIFIESTO-SHA256.txt")]
        if not manifests:
            raise ValueError("Falta el manifiesto.")
        for manifest in manifests:
            prefix = manifest.rsplit("/", 1)[0] + "/"
            lines = archive.read(manifest).decode("ascii").splitlines()
            if not lines:
                raise ValueError("Manifiesto vacío.")
            for line in lines:
                match = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9_.-]+)", line)
                if not match:
                    raise ValueError("Línea de manifiesto inválida.")
                digest, filename = match.groups()
                name = prefix + filename
                if name in checked or name not in names or hashlib.sha256(archive.read(name)).hexdigest() != digest:
                    raise ValueError("Archivo ausente, repetido o modificado.")
                checked.add(name)
            checked.add(manifest)
        if checked != set(names):
            raise ValueError("Hay archivos sin manifestar.")
    return {"status": "integridad comprobada", "files": len(checked), "sessions": len(manifests),
            "authenticity": "no verificada", "timestamp": "no validado"}
