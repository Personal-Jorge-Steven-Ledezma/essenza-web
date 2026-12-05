# Estado de la implementación · TLS Inspector 1.7.2

Actualización visual 1.7.2: cabecera y pestañas por tareas, formulario central de laboratorio, operador opcional con procedencia manual, preferencias de descarga recordadas, vistas de resultados y guías con el mismo tema, diseño adaptable y navegación de teclado. Pasaron 68 pruebas locales y la revisión con Chromium headless en escritorio/móvil emulado; registros y capturas en `evidence/ui-reference-*`. No se añadieron destinos externos al laboratorio. Los resultados de CI citados debajo para `e3f2723` corresponden a la base 1.7.1; no deben atribuirse automáticamente a esta actualización.

Entrega local del 5 de diciembre de 2026. Este estado sustituye las filas de trabajo pendiente de la revisión inicial de `PLAN_IMPLEMENTACION.md`; aquel documento se conserva como trazabilidad de la priorización. Implementar una función no equivale a validar todas las plataformas ni a cumplir literalmente los criterios incompatibles del documento original.

La suite de 64 pruebas pasó además en runners Ubuntu, Windows y macOS de GitHub para el commit `e3f2723`, después de corregir cierre de SQLite, resolución de nombre local en SMTP y cierre del servidor SSH sintético. La evidencia y el enlace de ejecución están en `evidence/user-stories-ci.json`. Esto no valida instaladores autónomos, accesos gráficos ni los equipos particulares del usuario.

## Cobertura por historia

La actualización visual 1.7.2 también aprobó la suite de 68 pruebas en Ubuntu, Windows y macOS, commit `dd75e58`. Su evidencia específica se conserva en `evidence/ui-reference-browser.json`, junto con el resultado de la revisión de navegador; no modifica los pendientes de instalación o uso manual en los equipos del usuario.

| Historia | Implementado y disponible | Límites que permanecen |
|---|---|---|
| HU-01 | HTTP conserva su protocolo; HTTPS registra versión/suite, certificado público, emisor, SAN, vigencia, huella, clave y firma del emisor. Confianza/nombre separados. Plazo total de inspección de 8 s | Sin notas A–F. Grupo/firma TLS de sesión no expuestos por el adaptador permanecen no observados. No clasifica DV/OV/EV |
| HU-02 | Instalación por usuario desde Python, lanzadores PowerShell/shell, datos separados, preparación de actualización con copia del código anterior y migración SQLite; flujo de CI de tres sistemas | Requiere Python 3.12+. No es un instalador autónomo firmado ni `.app` notarizada. La copia/migración se prueba; instalación completa y accesos Windows/macOS pendientes de ejecutar en esos sistemas. CI configurada, no acreditada por su mera existencia |
| HU-03 | Historial, CSV/JSON y CBOM CycloneDX 1.6 validado con esquemas oficiales locales; correo SMTP/IMAP STARTTLS de laboratorio | Describe evidencia disponible, no todas las versiones/suites aceptadas ni su orden. Una conexión por acción; sin credenciales |
| HU-04 | Importación de eventos con identificadores IANA exactos, selección final separada de oferta/reintento, dos resultados independientes, escenarios sintéticos clásico/híbrido/PQC y cálculo de Mosca | No convierte una importación en negociación local. No certifica CNSA ni seguridad total. PQC real dependiente de backend sigue no observado. Mosca usa supuestos, no predicciones |
| HU-05 | Artefactos públicos por sesión, manifiesto SHA-256, comprobación offline y ZIP. Los nuevos certificados se conservan en PEM | Integridad no acredita autenticidad ni sello temporal. Las sesiones antiguas declaran lo no conservado; no recuperan evidencia reconectando |
| HU-06 | Comparación por UUID con diferencias, ausencias, procedencia y advertencias de contexto; guías condicionadas nginx/OpenSSH con fuentes y reversión | No detecta con certeza una plataforma desde banners. Apache, IIS, HAProxy, Caddy, Postfix, Dovecot y equipos MikroTik/Cisco/Fortinet requieren recetas verificadas por versión. No configura equipos automáticamente |
| HU-07 | Laboratorios clásicos gestionados por el panel, un servicio permitido por vez; PKI educativa privada separada. Escenarios PQC sintéticos | No levanta servidores PQC reales ni exporta claves privadas en los informes. Servidores iniciados en otra terminal no son propiedad del panel |
| HU-08 | Botón de cierre con Host/Origin/CSRF; cancela sockets propios, detiene laboratorios propios y libera el panel. Comprobación posterior del navegador sin caché | La interfaz informa ausencia de respuesta, no certifica por sí sola la inexistencia de procesos. La prueba local comprueba puerto y que el servicio ajeno sobrevive. Windows nativo pendiente |
| HU-09 | Una fuente de versión en código, panel, título, cabecera HTTP y CLI; Acerca de, diagnóstico por backend, glosario y capacidades | Revisión visual y accesibilidad manual pendientes. Se conservan identificadores de campos/algoritmos sin traducir |
| HU-10 | Selección de categorías recordada, ZIP por sesión, lectura local DNSSEC/OCSP/CRL/PCAP/RFC 3161; resumen y huella del archivo | No se consultan OCSP/CRL/TSA/DNS externos; no se capturan interfaces. Firma/cadena/estado de revocación/sello no se validan criptográficamente. El PCAP solo se resume, no descifra TLS. Descarga explícita, sin descarga automática por defecto |

## Nuevos comandos (PowerShell)

Desde `tls-inspector`, con el entorno actualizado:

```powershell
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
.\.venv\Scripts\python.exe -m tls_inspector --version
.\.venv\Scripts\python.exe -m tls_inspector about
.\.venv\Scripts\python.exe -m tls_inspector panel --config examples\config.json --host 127.0.0.1 --port 8766

# Elegir una sola sesión con --session UUID, o exportar todo el historial:
.\.venv\Scripts\python.exe -m tls_inspector --output reports\evidencia.zip export --format zip
.\.venv\Scripts\python.exe -m tls_inspector verify-zip reports\evidencia.zip
.\.venv\Scripts\python.exe -m tls_inspector --output reports\cbom.json export --format cbom
.\.venv\Scripts\python.exe -m tls_inspector compare UUID_ANTES UUID_DESPUES

# Datos inventados con marca sintética; no inician servidores:
.\.venv\Scripts\python.exe -m tls_inspector scenario hibrido
.\.venv\Scripts\python.exe -m tls_inspector pqc-import examples\pqc-hibrido.json

# Archivos locales aportados; solo lectura de estructura:
.\.venv\Scripts\python.exe -m tls_inspector evidence ocsp ruta\respuesta.der
.\.venv\Scripts\python.exe -m tls_inspector evidence crl ruta\lista.crl
.\.venv\Scripts\python.exe -m tls_inspector evidence dnssec ruta\zona.txt
.\.venv\Scripts\python.exe -m tls_inspector evidence pcap ruta\captura.pcap
.\.venv\Scripts\python.exe -m tls_inspector evidence timestamp ruta\respuesta.tsr
```

Las salidas no sobrescriben archivos existentes. Los datos nuevos se conservan en el historial seleccionado mediante `--db` y en `sessions/<uuid>/` junto al archivo SQLite. El ZIP utiliza el contenido original conservado, no consulta destinos. Los lectores de evidencia solo conservan resumen, nombre de archivo y hash: no incluyen PCAP crudo ni secretos de sesión en los paquetes.

En el panel, «Iniciar laboratorio» utiliza únicamente los IDs educativos de la configuración y genera la PKI en `reports/private-lab/` cuando hace falta. La ruta privada no se exporta. Después se inspecciona manualmente ese único servicio. «Detener laboratorios» y «Cerrar» no afectan a servicios externos o iniciados por CLI en otra terminal. La PKI educativa dura siete días: si caduca, se conserva el fallo; el usuario puede mover la carpeta privada y regenerar explícitamente.

## Instalación y actualización por usuario

```powershell
# Windows con Python 3.12 instalado:
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

```bash
# Linux/macOS con Python 3.12+ y soporte venv:
sh scripts/install.sh
```

El instalador copia la aplicación sin `reports/`, claves privadas ni entorno del desarrollador; usa un entorno propio y pip con versiones fijadas. Conserva `data/`, crea `previous-app/` para reversión y migra el historial de la fuente solo si aún no existe uno en el destino. No mezcla ni sobrescribe historiales existentes. En Windows prepara accesos de usuario; en Unix prepara un `.command`. No se han ejecutado los accesos Windows/macOS en esta entrega. El proceso no instala Python ni modifica políticas del sistema; `-ExecutionPolicy Bypass` se aplica solo al proceso invocado.

Para ensayar solo la copia y migración en una carpeta nueva, sin descargas ni accesos:

```powershell
py -3.12 scripts\install.py --prefix C:\ruta\TLSInspector-prueba --prepare-only
```

Cerrar primero la instancia instalada antes de actualizar. Si la instalación de dependencias falla, la copia anterior permanece en `previous-app/` y los datos en `data/`; no se declara la actualización exitosa. La firma/notarización y los paquetes autónomos quedan fuera de esta entrega.

## Validación y referencias

Las pruebas nuevas están en `tests/test_user_stories.py`: integridad y alteración de ZIP, rutas maliciosas, validación CBOM, comparación, persistencia de artefactos, escenarios PQC ofrecidos/reintentados/finales, Mosca, archivos locales, STARTTLS de correo sin autenticación, exclusividad de puerto, gestión de laboratorio, cierre con servicio ajeno vivo y actualización de datos. El resultado de la ejecución completa se conserva en `evidence/user-stories-tests.txt`.

Ejecutar:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m pip check
```

Se verificó el entorno local Linux/WSL2 y la suite automatizada en runners Ubuntu, Windows y macOS. Interfaz gráfica de navegador, presentación de CSV en Excel/LibreOffice, instalación completa y accesos por plataforma en equipos del usuario siguen pendientes. La evidencia de CI identifica el commit probado; un workflow no ejecutado por sí solo no acredita compatibilidad.

- [CycloneDX 1.6 y esquemas](https://cyclonedx.org/docs/1.6/json/): contrato del CBOM. Copias locales y licencia en `schemas/`.
- [IANA TLS Parameters](https://www.iana.org/assignments/tls-parameters): códigos de Supported Groups y SignatureScheme usados por los mapas exactos.
- [dnspython zones](https://dnspython.readthedocs.io/en/stable/zone.html): lectura local; se prohíben INCLUDE/GENERATE y no se usa un resolver.
- [Scapy](https://scapy.readthedocs.io/en/latest/usage.html): el lector de PCAP se limita a `RawPcapReader`; no se invocan captura, envío ni exploración de red.
- [PyCA OCSP](https://cryptography.io/en/latest/x509/ocsp/) y [X.509](https://cryptography.io/en/latest/x509/reference/): lectura de respuestas, listas y certificados. Interpretar una estructura no verifica la confianza.
- [pyasn1-modules](https://github.com/pyasn1/pyasn1-modules): estructuras RFC 3161/CMS; el lector no implementa validación de firma ni cadena TSA.
- [nginx ssl_ecdh_curve](https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve) y [OpenSSH KexAlgorithms](https://man.openbsd.org/sshd_config#KexAlgorithms): referencias de las plantillas condicionadas a soporte local y revisión manual.

Ninguna de esas consultas documentales se dirige a las 54 URL del inventario. Las URL importadas siguen sin contactos de red por esta herramienta.
