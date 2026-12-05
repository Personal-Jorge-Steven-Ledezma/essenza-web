"""Interpretar identificadores oficiales exactos de evidencia importada; no genera tráfico."""
from jsonschema import Draft202012Validator

from .model import observe
from .passive import ROOT, import_records, read_json

GROUPS = {23: ("secp256r1", "clásico"), 24: ("secp384r1", "clásico"), 29: ("X25519", "clásico"),
          512: ("MLKEM512", "PQC"), 513: ("MLKEM768", "PQC"), 514: ("MLKEM1024", "PQC"),
          4587: ("SecP256r1MLKEM768", "híbrido"), 4588: ("X25519MLKEM768", "híbrido"),
          4589: ("SecP384r1MLKEM1024", "híbrido")}
SIGNATURES = {0x0403: ("ecdsa_secp256r1_sha256", "clásico"), 0x0804: ("rsa_pss_rsae_sha256", "clásico"),
              0x0805: ("rsa_pss_rsae_sha384", "clásico"), 0x0806: ("rsa_pss_rsae_sha512", "clásico"),
              0x0807: ("ed25519", "clásico"), 0x0904: ("mldsa44", "PQC"),
              0x0905: ("mldsa65", "PQC"), 0x0906: ("mldsa87", "PQC")}


def import_pqc(document):
    Draft202012Validator(read_json(ROOT / "pqc-evidence.schema.json")).validate(document)
    result = import_records({"records": [document["record"]]})[0]
    if result["observed_at_utc"] is None:
        raise ValueError("La evidencia criptográfica requiere fecha y fuente; las URL solas no bastan.")
    events = document["events"]
    for stage in ("server_hello_final", "certificate_verify"):
        if sum(e["stage"] == stage for e in events) > 1:
            raise ValueError("Solo se acepta una selección final por evidencia.")
    synthetic = result["source"]["kind"] == "synthetic"
    level = "sintético" if synthetic else "observado por la fuente"
    prefix = "sintético: " if synthetic else "según fuente: "
    observe(result, "imported_handshake_events", events, level, "Archivo local aportado; contenido no autenticado")
    result["status"] = "completo"
    for event in events:
        if event["stage"] == "server_hello_final":
            observe(result, "key_exchange_group", event, level, "Selección final declarada en ServerHello por la fuente")
            known = GROUPS.get(event["id"])
            if known and known[0] == event["name"]:
                result["interpretation"]["key_exchange"] = prefix + known[1]
        elif event["stage"] == "certificate_verify":
            observe(result, "handshake_signature", event, level, "CertificateVerify declarado por la fuente")
            known = SIGNATURES.get(event["id"])
            if known and known[0] == event["name"]:
                result["interpretation"]["authentication"] = prefix + known[1] + " (firma de saludo; cadena no validada por esta importación)"
    kind = document["record"]["observations"].get("certificate_public_key_type")
    if result["interpretation"]["authentication"] == "no observado" and kind in ("RSA", "EC", "Ed25519", "Ed448"):
        result["interpretation"]["authentication"] = prefix + "clásico (clave del certificado); firma de saludo no observada"
    result["interpretation"]["scope"] = "Interpretación de evidencia suministrada; no negociación local, verificación de cadena ni certificación de seguridad. Registros IANA por igualdad exacta."
    return result


def scenario(profile):
    if profile not in ("clasico", "hibrido", "pqc"):
        raise ValueError("Perfil sintético desconocido.")
    from .model import utc_now
    group_id = {"clasico": 29, "hibrido": 4588, "pqc": 514}[profile]
    signature_id = 0x0906 if profile == "pqc" else 0x0804
    return {"record": {"url": "https://lab.test:9601/", "name": "Demostración " + profile,
            "ip": "127.0.0.1", "port": 9601, "protocol": "https", "observed_at": utc_now(),
            "source": {"kind": "synthetic", "label": "Escenario educativo inventado; no se inició un servidor"},
            "observations": {"tls_version": "TLSv1.3", "certificate_public_key_type": "ML-DSA-87" if profile == "pqc" else "RSA",
                             "certificate_public_key_bits": 2048 if profile != "pqc" else 2592 * 8}},
            "events": [{"stage": "server_hello_final", "id": group_id, "name": GROUPS[group_id][0]},
                       {"stage": "certificate_verify", "id": signature_id, "name": SIGNATURES[signature_id][0]}]}


def mosca(x, y, z):
    import math
    values = [float(v) for v in (x, y, z)]
    if any(not math.isfinite(v) or v < 0 or v > 1000 for v in values):
        raise ValueError("Introduce años finitos entre 0 y 1000.")
    x, y, z = values
    return {"x_years_confidentiality": x, "y_years_migration": y, "z_years_hypothetical": z,
            "condition_x_plus_y_gt_z": x + y > z,
            "interpretation": "Priorizar revisión en este escenario" if x + y > z else "La desigualdad no se cumple en este escenario",
            "limits": "Supuestos aportados por el usuario; no predice computadores cuánticos ni certifica seguridad."}
