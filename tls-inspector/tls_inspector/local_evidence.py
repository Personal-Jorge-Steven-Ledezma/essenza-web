"""Lectores locales: disponibilidad no equivale a validez criptográfica."""
import hashlib
import io
from pathlib import Path

from .model import observe, report

KINDS = ("dnssec", "ocsp", "crl", "pcap", "timestamp")
MAX_SIZE = 10_000_000


def read_evidence(kind, data, filename="evidencia local"):
    try:
        return _read_evidence(kind, data, filename)
    except Exception as exc:
        raise ValueError(f"Archivo {kind} no interpretable: {type(exc).__name__}: {exc}") from exc


def _read_evidence(kind, data, filename):
    if kind not in KINDS or not data or len(data) > MAX_SIZE:
        raise ValueError("Tipo, tamaño o contenido de evidencia no permitido (máximo 10 MB).")
    result = report("local_evidence", {"file": Path(filename).name, "evidence_type": kind},
                    {"kind": "local_file", "label": "Archivo proporcionado por el usuario; sin consultas externas"})
    digest = hashlib.sha256(data).hexdigest()
    summary = {"sha256": digest, "size_bytes": len(data), "available": True,
               "cryptographic_validation": "no implementada", "status": "disponible; no verificado"}
    if kind == "crl":
        from cryptography import x509
        crl = (x509.load_pem_x509_crl if data.startswith(b"-----BEGIN") else x509.load_der_x509_crl)(data)
        summary.update(issuer=crl.issuer.rfc4514_string(), last_update_utc=crl.last_update_utc.isoformat(),
                       next_update_utc=crl.next_update_utc.isoformat() if crl.next_update_utc else None,
                       revoked_serials=[format(c.serial_number, "x") for c in crl][:500],
                       total_revoked=len(crl), signature_oid=crl.signature_algorithm_oid.dotted_string)
    elif kind == "ocsp":
        from cryptography.x509 import ocsp
        response = ocsp.load_der_ocsp_response(data)
        summary["response_status"] = response.response_status.name
        if response.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL:
            summary["produced_at_utc"] = response.produced_at_utc.isoformat()
            summary["responses"] = [{"serial": format(item.serial_number, "x"),
                                      "declared_certificate_status": item.certificate_status.name,
                                      "this_update_utc": item.this_update_utc.isoformat(),
                                      "next_update_utc": item.next_update_utc.isoformat() if item.next_update_utc else None}
                                     for item in response.responses][:500]
    elif kind == "dnssec":
        import dns.zone
        import dns.rdatatype
        # Prohibir inclusiones de archivos externos y directivas generadoras.
        text = data.decode("utf-8")
        if "$INCLUDE" in text.upper() or "$GENERATE" in text.upper():
            raise ValueError("La zona no admite INCLUDE ni GENERATE.")
        zone = dns.zone.from_text(text, origin=".", check_origin=False, allow_include=False)
        records = []
        for name, node in zone.nodes.items():
            for dataset in node.rdatasets:
                if dataset.rdtype in (dns.rdatatype.DNSKEY, dns.rdatatype.DS, dns.rdatatype.RRSIG, dns.rdatatype.NSEC, dns.rdatatype.NSEC3):
                    records.append({"name": str(name), "type": dns.rdatatype.to_text(dataset.rdtype), "count": len(dataset)})
        summary.update(records=records[:500], chain_validation="no implementada", record_present=bool(records))
    elif kind == "pcap":
        from scapy.utils import RawPcapReader
        count, total = 0, 0
        with RawPcapReader(io.BytesIO(data)) as reader:
            linktype = reader.linktype
            for packet, metadata in reader:
                count += 1
                total += len(packet)
                if count > 100000:
                    raise ValueError("Demasiados paquetes (máximo 100000).")
        summary.update(packet_count=count, captured_bytes=total, link_type=linktype,
                       tls_group="no observado", note="Resumen del archivo; no captura interfaces ni descifra TLS.")
    else:
        from pyasn1.codec.der.decoder import decode
        from pyasn1_modules import rfc3161
        token, trailing = decode(data, asn1Spec=rfc3161.TimeStampResp())
        if trailing:
            raise ValueError("Bytes adicionales después del sello.")
        summary["response_status"] = int(token["status"]["status"])
        summary["timestamp_validation"] = "no implementada; hora y firma no validadas"
        if int(token["status"]["status"]) in (0, 1):
            from pyasn1_modules import rfc5652
            if not token["timeStampToken"].hasValue():
                raise ValueError("Respuesta de éxito sin token temporal.")
            signed, rest = decode(token["timeStampToken"]["content"].asOctets(), asn1Spec=rfc5652.SignedData())
            if rest or str(signed["encapContentInfo"]["eContentType"]) != "1.2.840.113549.1.9.16.1.4":
                raise ValueError("El contenido no es TSTInfo.")
            info, rest = decode(signed["encapContentInfo"]["eContent"].asOctets(), asn1Spec=rfc3161.TSTInfo())
            if rest:
                raise ValueError("Contenido temporal con bytes adicionales.")
            summary.update(declared_time=str(info["genTime"]), policy_oid=str(info["policy"]),
                           message_imprint_oid=str(info["messageImprint"]["hashAlgorithm"]["algorithm"]),
                           message_imprint_hex=info["messageImprint"]["hashedMessage"].asOctets().hex(),
                           note="Hora e imprint declarados por el token; firma, cadena TSA y correspondencia con evidencia no verificadas.")
    observe(result, kind + "_summary", summary, "observado", "Lectura local de estructura; no se verifica firma, cadena, emisor ni vigencia")
    return result
