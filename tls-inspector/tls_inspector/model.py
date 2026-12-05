"""Formato de evidencia compartido por adaptadores y futuras interfaces."""
from datetime import datetime, timezone
from uuid import uuid4

_UNSET = object()


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def report(mode, target, source, observed_at=_UNSET):
    return {
        "schema_version": "1.7", "id": str(uuid4()), "mode": mode,
        "created_at_utc": utc_now(), "observed_at_utc": utc_now() if observed_at is _UNSET else observed_at,
        "source": source, "target": target, "status": "completo",
        "observations": {}, "errors": [],
        "interpretation": {
            "key_exchange": "no observado", "authentication": "no observado",
            "scope": "Sin puntaje ni certificación; se interpreta solo la evidencia disponible. Hora UTC del reloj local, sin sello temporal validado.",
        },
    }


def observe(result, field, value=None, level="no observado", method="No disponible"):
    result["observations"][field] = {
        "value": value, "level": level, "method": method,
        "source": result["source"], "observed_at_utc": result["observed_at_utc"],
        "target": result["target"],
    }


def unknown_crypto(result):
    for name in ("tls_version", "cipher_suite", "key_exchange_group",
                 "certificate", "certificate_signature", "handshake_signature"):
        observe(result, name)
