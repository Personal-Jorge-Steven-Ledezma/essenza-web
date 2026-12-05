"""Conversión de la evidencia observada, validada con el esquema oficial local."""
import json
from uuid import uuid4

from jsonschema import Draft7Validator, FormatChecker
from referencing import Registry, Resource

from . import __version__
from .model import utc_now
from .passive import ROOT


def validator():
    folder = ROOT / "schemas"
    registry = Registry()
    for path in folder.glob("*.schema.json"):
        schema = json.loads(path.read_text())
        resource = Resource.from_contents(schema)
        for uri in (schema.get("$id", ""), "http://cyclonedx.org/schema/" + path.name):
            if uri:
                registry = registry.with_resource(uri, resource)
    schema = json.loads((folder / "bom-1.6.schema.json").read_text())
    return Draft7Validator(schema, registry=registry, format_checker=FormatChecker())


def make_cbom(reports):
    components = []
    for result in reports:
        for field, evidence in result["observations"].items():
            value = evidence["value"]
            if value is None or field not in ("tls_version", "cipher_suite", "key_exchange_group", "certificate", "certificate_signature", "handshake_signature", "ssh_host_key"):
                continue
            asset_type = "certificate" if field == "certificate" else "protocol" if field == "tls_version" else "algorithm" if field != "ssh_host_key" else "related-crypto-material"
            components.append({"type": "cryptographic-asset", "bom-ref": f"urn:uuid:{result['id']}:{field}",
                               "name": field, "cryptoProperties": {"assetType": asset_type},
                               "properties": [{"name": key, "value": json.dumps(val, ensure_ascii=True, sort_keys=True)} for key, val in {
                                   "tls-inspector:report-id": result["id"], "tls-inspector:value": value,
                                   "tls-inspector:evidence-level": evidence["level"], "tls-inspector:source": evidence["source"],
                                   "tls-inspector:target": evidence["target"], "tls-inspector:observed-at": evidence["observed_at_utc"]}.items()]})
    output = {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid4()),
              "version": 1, "metadata": {"timestamp": utc_now(),
              "properties": [{"name": "tls-inspector:version", "value": __version__},
                             {"name": "tls-inspector:scope", "value": "Solo evidencia conservada; no inventario completo del servidor ni certificación"},
                             {"name": "tls-inspector:reports", "value": json.dumps([r["id"] for r in reports])}]},
              "components": components}
    validator().validate(output)
    return output
