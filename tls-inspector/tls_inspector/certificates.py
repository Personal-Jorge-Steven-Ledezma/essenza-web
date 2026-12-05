import ipaddress
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448
from service_identity.cryptography import verify_certificate_hostname, verify_certificate_ip_address
from service_identity.exceptions import CertificateError, VerificationError


def parse_certificate(data):
    if len(data) > 1_000_000:
        raise ValueError("Certificado demasiado grande.")
    loader = x509.load_pem_x509_certificate if data.startswith(b"-----BEGIN") else x509.load_der_x509_certificate
    return loader(data)


def certificate_details(cert):
    key = cert.public_key()
    kind, bits = "no observado", None
    for klass, label, fixed_bits in ((rsa.RSAPublicKey, "RSA", None),
                                    (ec.EllipticCurvePublicKey, "EC", None),
                                    (ed25519.Ed25519PublicKey, "Ed25519", 256),
                                    (ed448.Ed448PublicKey, "Ed448", 456)):
        if isinstance(key, klass):
            kind, bits = label, fixed_bits or key.key_size
            break
    if cert.public_key_algorithm_oid.dotted_string == "1.2.840.10040.4.1":
        kind, bits = "DSA", key.key_size
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = [{"type": type(n).__name__, "value": str(n.value)} for n in san]
    except x509.ExtensionNotFound:
        names = []
    now = datetime.now(timezone.utc)
    try:
        signature_hash = cert.signature_hash_algorithm
        signature_hash = signature_hash.name if signature_hash else None
    except UnsupportedAlgorithm:
        signature_hash = "no observado"
    return {
        "subject": cert.subject.rfc4514_string(), "issuer": cert.issuer.rfc4514_string(),
        "serial_hex": format(cert.serial_number, "x"), "san": names,
        "not_before_utc": cert.not_valid_before_utc.isoformat(),
        "not_after_utc": cert.not_valid_after_utc.isoformat(),
        "valid_at_local_clock": cert.not_valid_before_utc <= now <= cert.not_valid_after_utc,
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "public_key": {"type": kind, "size_bits": bits,
                       "curve": key.curve.name if isinstance(key, ec.EllipticCurvePublicKey) else None},
        "signature": {"oid": cert.signature_algorithm_oid.dotted_string,
                      "hash": signature_hash},
    }


def name_match(cert, expected_name):
    try:
        try:
            ipaddress.ip_address(expected_name)
        except ValueError:
            verify_certificate_hostname(cert, expected_name)
        else:
            verify_certificate_ip_address(cert, expected_name)
        return {"status": "coincide", "expected_name": expected_name}
    except (VerificationError, CertificateError) as exc:
        return {"status": "no coincide", "expected_name": expected_name, "reason": str(exc)}


def add_certificate(result, cert):
    from .model import observe
    details = certificate_details(cert)
    observe(result, "certificate", details, "observado", "X.509 recibido; PyCA cryptography")
    observe(result, "certificate_pem", cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            "observado", "Certificado público recibido o leído; sin clave privada")
    observe(result, "certificate_signature", details["signature"], "observado", "OID del certificado del emisor")
    if details["public_key"]["type"] in {"RSA", "EC", "Ed25519", "Ed448", "DSA"}:
        result["interpretation"]["authentication"] = "clásico (clave del certificado); firma del saludo no observada"
