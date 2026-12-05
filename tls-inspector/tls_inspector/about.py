import platform
import ssl
from importlib.metadata import version

from cryptography.hazmat.backends.openssl.backend import backend

from . import __version__

GLOSSARY = {
    "TLS": "Transport Layer Security (seguridad de la capa de transporte)",
    "HTTP": "Hypertext Transfer Protocol (protocolo de transferencia de hipertexto)",
    "HTTPS": "HTTP sobre TLS", "SSH": "Secure Shell (canal seguro)",
    "FTP": "File Transfer Protocol (transferencia de archivos)", "FTPS": "FTP sobre TLS",
    "SMTP": "Simple Mail Transfer Protocol (transferencia de correo)",
    "IMAP": "Internet Message Access Protocol (acceso al correo)",
    "STARTTLS": "Inicio de TLS en una conexión inicialmente sin TLS",
    "PQC": "Post-Quantum Cryptography (criptografía poscuántica)",
    "CBOM": "Cryptography Bill of Materials (lista de materiales criptográficos)",
    "SAN": "Subject Alternative Name (nombres alternativos del certificado)",
    "SNI": "Server Name Indication (nombre de servidor enviado en TLS)",
    "CA": "Certification Authority (autoridad de certificación)",
    "OID": "Object Identifier (identificador de objeto)",
    "RSA": "Rivest–Shamir–Adleman (algoritmo de clave pública)",
    "EC": "Elliptic Curve (curva elíptica)", "ECDSA": "Elliptic Curve Digital Signature Algorithm",
    "ML-KEM": "Module-Lattice Key-Encapsulation Mechanism", "ML-DSA": "Module-Lattice Digital Signature Algorithm",
    "JSON": "JavaScript Object Notation (formato de datos)", "CSV": "Comma-Separated Values (valores separados por comas)",
    "DNSSEC": "Domain Name System Security Extensions", "OCSP": "Online Certificate Status Protocol",
    "CRL": "Certificate Revocation List (lista de revocación)", "PCAP": "Packet Capture (archivo de captura)",
    "TSA": "Time Stamping Authority (autoridad de sellado temporal)",
    "SHA-256": "Secure Hash Algorithm de 256 bits (función de resumen)",
    "CLI": "Command-Line Interface (interfaz de línea de comandos)", "UTC": "Coordinated Universal Time",
}


def diagnostics(runtime=None):
    return {"product": "TLS Inspector · Edición educativa", "version": __version__,
            "platform": platform.system(), "architecture": platform.machine(),
            "python": platform.python_version(), "ssl_backend": ssl.OPENSSL_VERSION,
            "cryptography_backend": backend.openssl_version_text(),
            "dependencies": {name: version(name) for name in ("cryptography", "paramiko", "jsonschema")},
            "runtime": runtime.describe() if runtime else {"owned_laboratories": [], "active_inspections": 0},
            "limits": ["Destinos activos exclusivamente loopback", "Una conexión por inspección; sin autenticación de usuario",
                       "Grupo TLS y firma del saludo no expuestos por el adaptador: no observados",
                       "Lectura local de evidencias adicionales; validación de firma/cadena no implementada",
                       "Instalación y uso gráfico en equipos Windows/macOS del usuario pendientes de validar; sin certificación de seguridad"],
            "glossary": GLOSSARY}
