# TLS Inspector 1.7.2 · Edición educativa

**Interfaz 1.7.2:** el panel se reorganizó a partir de la captura visual aportada por el usuario, con cabecera compacta, tema verde oscuro, siete pestañas y formulario de inspección central. La selección de objetivo sigue limitada a servicios de loopback configurados; el inventario pasivo conserva las URL externas. El operador opcional se registra como dato declarado y las categorías elegidas se usan para la próxima descarga, sin eliminar datos del historial.

Se aprobaron **68 pruebas locales** y una revisión con Chromium headless en escritorio (1440×1080) y móvil emulado (390×844): navegación por pestañas/teclado, enlaces con fragmento, selección de servicio, ausencia de desbordamiento horizontal y ninguna petición externa. Evidencia: [resultado del navegador](evidence/ui-reference-browser.json), [captura de escritorio](evidence/ui-reference-desktop.png), [captura móvil](evidence/ui-reference-mobile.png) y `evidence/ui-reference-tests.txt`. La revisión no sustituye pruebas manuales en un móvil real ni acredita por sí sola accesibilidad completa.

Para repetir la comprobación visual, con el panel y `examples/config.json` en `127.0.0.1:8766`, instala las herramientas opcionales de `requirements-dev.txt`, ejecuta `python -m playwright install chromium --only-shell` y luego `python scripts/check_ui_browser.py`. El script no envía inspecciones, no cambia preferencias y bloquea peticiones fuera del panel local. En este entorno se usó Node 20 instalado mediante `PLAYWRIGHT_NODEJS_PATH=/usr/bin/node`; Playwright y Chromium de prueba se prepararon en `/tmp`, separados del entorno de ejecución de la aplicación.

**Actualización de historias de usuario:** ya están disponibles Acerca de, cierre controlado, laboratorios gestionados, ZIP con manifiesto verificable, comparación, CBOM CycloneDX 1.6, escenarios PQC sintéticos, lectores locales de evidencia y correo STARTTLS. Consulta [Estado de implementación y comandos nuevos](ESTADO_IMPLEMENTACION.md) para distinguir lo implementado de las verificaciones pendientes. El resto de este README conserva la guía de las primeras etapas; el estado nuevo prevalece para funciones ampliadas.

Entregas ejecutables: **etapas 1 y 2**, consola en español, panel local, inventario pasivo, HTTP/HTTPS/SSH/FTP/FTPS de laboratorio, certificados públicos, historial SQLite y exportación JSON/CSV. Implementación independiente desde cero. No necesita código ni instalador del profesor. No es una certificación de seguridad ni una herramienta de evaluación de vulnerabilidades.

La revisión de las diez historias del documento del usuario, su estado real y el orden propuesto de desarrollo están en [Plan de implementación](PLAN_IMPLEMENTACION.md). Ese plan describe trabajo pendiente; no amplía los destinos permitidos ni acredita funciones aún no desarrolladas.

## Arquitectura y límites

```mermaid
flowchart TD
  CLI[CLI argparse] --> Passive[Importación y captura pasiva]
  CLI --> Engine[Motor HTTP y HTTPS]
  CLI --> Certificate[Certificado local]
  Passive --> Model[Modelo de evidencia JSON]
  Engine --> Policy[Configuración explícita: protocolo, IP, puerto]
  Policy --> Socket[Un socket: 127.0.0.1 o ::1]
  Socket --> Model
  Certificate --> Model
  Panel[Panel loopback] --> Engine
  Panel --> Passive
  Engine --> Protocols[SSH y FTP / AUTH TLS sin autenticar]
  Model --> Storage[SQLite, historial y exportación JSON / CSV]
```

- `tls_inspector/model.py`: cada observación conserva valor, nivel de evidencia, fuente, hora UTC, destino y método.
- `passive.py`: validación de un JSON local y normalización de fechas; nunca conecta. No hay API Shodan, DNS ni aperturas de URL. La captura manual usa el mismo flujo.
- `engine.py`: entrada de un único servicio permitido, una conexión TCP y, en HTTPS/FTPS, un saludo TLS. Socket con IP literal; el nombre esperado solo se usa para SNI, coincidencia SAN y Host HTTP. No hay escaneo, rangos, listas, proxies, redirecciones, autenticación de usuario ni reintentos inseguros. GET siempre solicita `/` y solo lee cabeceras.
- `certificates.py`: PyCA para X.509 y huellas; service-identity para nombres. No implementa primitivas criptográficas.
- `protocols.py`: SSH con Paramiko antes de autenticar; FTP con saludo y FTPS explícito con `AUTH TLS`, reutilizando el registro TLS del motor.
- `__main__.py` y `web.py`: CLI y panel llaman las mismas funciones del motor. `storage.py` guarda el mismo esquema en SQLite. `exporting.py` genera JSON completo y CSV con una fila por observación.
- `lab.py` y `lab_services.py`: servicios de práctica y PKI educativa generada localmente. `reproduce.py` y `reproduce_stage2.py`: demostraciones secuenciales que conservan evidencia pública.

La CLI solo inicia una inspección desde `inspect --config ... --service UN_ID`. El panel requiere pulsar el botón de un único servicio permitido. La configuración es la lista explícita de permisos y debe mantenerse bajo control local. La función de motor también verifica IP, protocolo y puerto. Un archivo importado jamás se transforma en una orden de inspección. No se inspecciona automáticamente un historial o inventario.

Solo se aceptan exactamente `127.0.0.1` y `::1`, incluso si otras direcciones pertenecen a loopback. Los puertos deben ser enteros individuales. No se resuelven nombres de destinos. El cliente tiene timeout de socket de tres segundos; no es un límite total contra un servicio lento. Se requiere Python 3.12 de 64 bits para reproducir el entorno documentado.

## Esquemas JSON

`inventory.schema.json` define la entrada pasiva estricta; `report.schema.json` define la salida, siempre un array, incluso con un solo resultado. No son intercambiables. La entrada rechaza campos desconocidos, claves JSON duplicadas, fechas sin zona y URL con credenciales, consultas o fragmentos. No incluyas secretos dentro de nombres, fuentes o banners de texto libre.

Ejemplo de una observación de salida, abreviado únicamente para explicar el formato:

```json
{
  "schema_version": "1.7",
  "mode": "passive",
  "source": {"kind": "synthetic", "label": "Ejemplo inventado"},
  "observations": {
    "key_exchange_group": {
      "value": "X25519MLKEM768",
      "level": "sintético",
      "method": "Importación local; sin comprobación de red",
      "source": {"kind": "synthetic", "label": "Ejemplo inventado"},
      "observed_at_utc": "2026-12-05T15:00:00Z",
      "target": {"ip": "192.0.2.10", "port": 443, "protocol": "https"}
    }
  },
  "interpretation": {"key_exchange": "no observado", "authentication": "no observado"}
}
```

El ejemplo completo importable está en `examples/passive.json`. `192.0.2.0/24` y `example.invalid` representan datos ficticios; la herramienta no los contacta. Cambia `source.kind` a `shodan` únicamente cuando hayas copiado datos de esa fuente. Los valores se etiquetan **observado por la fuente**; nunca negociados localmente. `synthetic` siempre produce **sintético**. Un valor ausente tiene `value: null` y nivel **no observado**. La hora normalizada procede del dato o reloj local: no es un sello validado.

El esquema comprueba estructura, no autenticidad. En esta etapa se interpretan criptográficamente solo certificados leídos localmente o recibidos en el laboratorio. Las importaciones conservan sus afirmaciones sin convertirlas en mediciones locales ni autenticación verificada.

### Listado del usuario: 54 destinos pendientes

`examples/colombia-targets.json` incorpora las 54 URL proporcionadas por el usuario. `examples/colombia-urls.txt` conserva la lista normalizada: se retiraron las barras de escape y se añadió `/` al final. Se conservaron los dominios y subdominios tal como se aportaron, incluidos `ecciold`, `repository`, `virtual` y `banco.itau.co`. No se verificaron su disponibilidad, identidad institucional, DNS ni TLS.

Los registros tienen `ip: null`, `observed_at: null`, `observations: {}` y fuente manual del usuario; son destinos **pendientes de evidencia**, no resultados sintéticos ni mediciones. HTTPS y el puerto 443 se derivan del esquema de la URL, no de una conexión observada. `created_at_utc` refleja solo la importación; no se rellena la fecha de observación con la hora actual. El esquema permite fecha desconocida únicamente sin observaciones aportadas.

Puedes importar el archivo desde el panel o con:

```powershell
.\.venv\Scripts\python.exe -m tls_inspector --output reports\colombia-pasivo.json import examples\colombia-targets.json
```

La importación solo los guarda en el historial/inventario. No añade permisos de laboratorio ni botones para conectarse a ellos. Para incorporar evidencia posterior, aporta observaciones copiadas manualmente con fuente y fecha; ninguna se etiqueta como negociación realizada por esta herramienta.

## Instalación en PowerShell (Windows 10/11)

Desde esta carpeta, con Python 3.12 instalado:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m tls_inspector --help
```

No hace falta activar el entorno ni cambiar la política de ejecución de PowerShell. `requirements.txt` fija dependencias directas y transitivas; `requirements.in` identifica las directas. La instalación descarga paquetes; **el inventario y las inspecciones no consultan servicios externos**. Las versiones se comprobaron disponibles en PyPI al preparar esta entrega; el lock no incluye hashes y no garantiza reproducibilidad binaria entre plataformas.

### Inventario pasivo: cero conexiones

```powershell
.\.venv\Scripts\python.exe -m tls_inspector --output reports\pasivo.json import examples\passive.json
.\.venv\Scripts\python.exe -m tls_inspector validate-report reports\pasivo.json
.\.venv\Scripts\python.exe -m tls_inspector --output reports\manual.json add --url 'ssh://example.invalid:22/' --name 'Servidor de ejemplo' --ip 192.0.2.20 --port 22 --protocol ssh --observed-at '2026-12-05T15:00:00Z' --source synthetic --source-label 'Banner inventado' --banner 'SSH-2.0-Ejemplo'
```

La segunda captura registra un banner anunciado ficticio; no demuestra una negociación SSH. Los informes se crean en archivos nuevos y no sobrescriben salidas existentes. Cambia el nombre del archivo al repetir. Las operaciones de captura, importación e inspección guardan también sus resultados en `reports/history.sqlite3`, incluidos los fallos de inspección. Usa `--db ruta` antes del subcomando para elegir otro historial. Salida de proceso: `0` operación completa, `1` inspección fallida con evidencia JSON, `2` entrada/configuración/archivo inválido. `history` y `export` devuelven 0 al leer correctamente, aunque incluyan inspecciones fallidas. Un inventario importado completo solo significa que se pudo importar.

### Laboratorio reproducible

Genera certificados de práctica de siete días. Las claves `.key` son efímeras para el servidor, se guardan solo en `lab/` ignorado por Git, y nunca se incluyen en reportes. En Windows `chmod` no sustituye los permisos NTFS: mantén esa carpeta en tu perfil privado. Para regenerar, usa una carpeta nueva y ajusta `ca_file`.

```powershell
.\.venv\Scripts\python.exe -m tls_inspector.lab generate
```

En una terminal inicia un servicio; en otra ejecuta su inspección. Detén el servidor con Ctrl+C antes de pasar al siguiente protocolo.

```powershell
# Terminal A: HTTP
.\.venv\Scripts\python.exe -m tls_inspector.lab serve --protocol http --port 8080
# Terminal B
.\.venv\Scripts\python.exe -m tls_inspector --output reports\http.json inspect --config examples\config.json --service http-local
```

El resultado esperado es código 302, Location hacia `https://example.invalid/no-visitar`, `tls_present: false`, TLS no observado y destino HTTP. No se visita Location.

```powershell
# Terminal A: HTTPS (después de detener HTTP)
.\.venv\Scripts\python.exe -m tls_inspector.lab serve --protocol https --port 8443 --key-type rsa
# Terminal B: ejecutar por separado
.\.venv\Scripts\python.exe -m tls_inspector --output reports\https.json inspect --config examples\config.json --service https-local
.\.venv\Scripts\python.exe -m tls_inspector --output reports\nombre-incorrecto.json inspect --config examples\config.json --service https-wrong-name
.\.venv\Scripts\python.exe -m tls_inspector --output reports\ca-no-confiable.json inspect --config examples\config.json --service https-untrusted
.\.venv\Scripts\python.exe -m tls_inspector certificate lab\rsa.pem --expected-name lab.test
```

En HTTPS confiable se valida la cadena con OpenSSL `CERT_REQUIRED` usando exclusivamente `ca_file` cuando se proporciona, o el almacén predeterminado de Python en caso contrario. La coincidencia se verifica separadamente mediante service-identity. Se envía GET solo si ambas validaciones pasan. OpenSSL valida vigencia y cadena conforme a su política; no se verifica revocación.

Nombre incorrecto: cadena **validada**, nombre **no coincide**, estado **fallido**. CA no confiable: cadena **fallida** con código y motivo, nombre y certificado **no observados**. No hay segunda conexión con `CERT_NONE`. Si el servicio no existe, se registra el error; el resultado no se sustituye silenciosamente por evidencia inventada.

El lector de archivo muestra SAN, emisor, vigencia según reloj local, huella SHA-256, clave y firma del emisor. Leer un certificado y hacer coincidir SAN no valida su firma ni su cadena. Una clave RSA 2048 de la hoja y una firma ECDSA de la CA pueden coexistir en este laboratorio.

Detén el servidor RSA e inicia `--key-type ecdsa` para observar una clave EC de 256 bits. En ambos casos el grupo de intercambio y la firma del saludo permanecen **no observados**: la API pública de `ssl` usada aquí no los expone. Se conserva el nombre de suite que devuelve OpenSSL; no se lo usa como identificador de grupo ni se clasifica por fragmentos de nombre. El informe señala autenticación clásica por la clave del certificado, sin afirmar que haya observado el algoritmo de CertificateVerify.

### Pruebas y evidencia para mostrar

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m tls_inspector.reproduce --output-dir reports\evidencia-nueva
.\.venv\Scripts\python.exe -m tls_inspector validate-report reports\evidencia-nueva\results.json
```

`reproduce` ejecuta un servicio temporal por vez, puertos elegidos por el sistema, y termina los servidores. Conserva certificados públicos para contrastar las huellas y elimina las claves temporales. Los certificados son sintéticos; los saludos HTTP/TLS son observaciones reales de loopback. Los últimos dos registros son importaciones sintéticas. Repetir produce nuevas claves, huellas, UUID, horas y puertos.

Para contrastar con otra herramienta instalada localmente, sin red:

```powershell
certutil -hashfile reports\evidencia-nueva\rsa.pem SHA256
# Lo anterior calcula el hash del archivo PEM: NO es la huella DER del certificado.
# Para comparar la huella del informe, con OpenSSL instalado:
openssl x509 -in reports\evidencia-nueva\rsa.pem -noout -fingerprint -sha256 -issuer -dates -text
```

La huella del informe corresponde al certificado DER. OpenSSL suele representarla con `:` y mayúsculas; normaliza eso al comparar. Contrasta SAN, `Public-Key`, algoritmo de clave y `Signature Algorithm` con el JSON. Las pruebas comparan además la huella usando el certificado público original.

## Etapa 2: panel, protocolos, historial y exportación

Después de instalar las dependencias actualizadas, desde esta carpeta:

```powershell
.\.venv\Scripts\python.exe -m tls_inspector panel --config examples\config.json --port 8765
```

Abre manualmente `http://127.0.0.1:8765/` en el navegador del mismo equipo. El servidor no abre el navegador ni los servicios del inventario. No uses `localhost`: el panel comprueba Host y origen contra la IP literal y puerto mostrados. Opcionalmente admite `--host ::1`, usando la URL con corchetes que imprime. El proceso conserva una instantánea de la configuración al arrancar; reinícialo para aplicar cambios de permisos.

El panel ofrece cinco tarjetas, importación de JSON desde un archivo leído por el navegador o texto pegado, captura manual, inventario pasivo, últimos 200 resultados y exportación del historial completo. Cada acción de inspección es un POST con token de formulario y comprobación de Origin/Host; un bloqueo impide dos acciones simultáneas en ese proceso. Leer la página o exportar no ejecuta inspecciones.

Arranca **un solo servicio de práctica por vez** en otra terminal y pulsa su botón en el panel, o usa la CLI:

```powershell
# Elige UNO, detén con Ctrl+C antes de pasar al siguiente:
.\.venv\Scripts\python.exe -m tls_inspector.lab serve --protocol ssh --port 2222
.\.venv\Scripts\python.exe -m tls_inspector.lab serve --protocol ftp --port 2121
.\.venv\Scripts\python.exe -m tls_inspector.lab serve --protocol ftps --port 2122

# Desde otra terminal, inspecciona solo el servicio que iniciaste:
.\.venv\Scripts\python.exe -m tls_inspector --output reports\ssh.json inspect --config examples\config.json --service ssh-local
.\.venv\Scripts\python.exe -m tls_inspector --output reports\ftp.json inspect --config examples\config.json --service ftp-local
.\.venv\Scripts\python.exe -m tls_inspector --output reports\ftps.json inspect --config examples\config.json --service ftps-local

.\.venv\Scripts\python.exe -m tls_inspector history
.\.venv\Scripts\python.exe -m tls_inspector --output reports\historial.json export --format json
.\.venv\Scripts\python.exe -m tls_inspector --output reports\historial.csv export --format csv
```

FTPS necesita la PKI creada por `lab generate`. Los servidores de práctica no implementan cuentas, inicio de sesión ni transferencia. En SSH, Paramiko genera una clave de host temporal nueva cada vez que arranca el servicio; cambiará su huella.

**SSH:** se inicia el transporte normal con `Transport.start_client`, se registra el banner como **anunciado** y, si el intercambio termina, la clave pública de host, tamaño y huella SHA-256 de `get_remote_server_key`. No se usa `SSHClient.connect`, agente SSH, claves privadas del usuario, credenciales, métodos `auth_*` ni canales. Una huella recibida no valida identidad: no hay comprobación `known_hosts`. `ssh-rsa` identifica la clave, no prueba que el algoritmo de firma de sesión sea `ssh-rsa`; podría ser, por ejemplo, RSA-SHA2. El adaptador no usa atributos privados ni listas de algoritmos ofrecidos para afirmar negociación. Intercambio, algoritmo de host negociado y firma del saludo quedan **no observados**. Un saludo de texto seguido de cierre se conserva aunque el transporte falle.

**FTP:** se lee el saludo, incluidas respuestas multilínea limitadas, y se cierra sin enviar comandos de sesión. **FTPS explícito:** después del saludo se envía solo `AUTH TLS`; exige respuesta 234, negocia y valida TLS del canal de control con el mismo motor que HTTPS, y cierra. No se envían USER/PASS, PBSZ/PROT, PASV/PORT ni comandos de datos. El campo `ftps_data_protection` permanece **no observado**, incluso cuando el control tiene TLS válido. Cadena rechazada o nombre incorrecto producen un informe fallido, igual que HTTPS.

**Salida web:** se escapan etiquetas, atributos y JSON mostrado como texto; los datos importados nunca se convierten en enlaces visitables. Los recursos CSS/JS son locales. CSP prohíbe recursos externos y marcos; el panel rechaza Host ajenos, Origin ajeno o ausente, token incorrecto y acciones entre sitios. Este servidor `http.server` se destina exclusivamente al laboratorio local; no es un servicio de producción.

**CSV:** una fila por campo observado con destino, fuente, UTC, método, nivel, estado, errores e interpretación; usa el escritor CSV con comillas y neutraliza `=`, `+`, `-`, `@` tras espacios/controles Unicode mediante apóstrofo. La descarga web incluye BOM UTF-8. El JSON conserva los valores originales y es el formato de evidencia principal. Las pruebas comprueban las celdas exportadas; falta comprobar su presentación real en Excel/LibreOffice sobre Windows.

Para contrastar SSH y FTPS, muestra el JSON y las trazas locales de práctica de `evidence/linux-stage2/panel-evidence.json`. SSH no debe registrar intentos de autenticación ni canales; FTP no debe registrar comandos; FTPS debe registrar únicamente `AUTH TLS`. La huella SSH de `ssh-host.pub` puede compararse sin red con `ssh-keygen -lf evidence/linux-stage2/ssh-host.pub -E sha256` si OpenSSH está instalado. Para FTPS contrasta `rsa.pem` con `openssl x509` igual que en etapa 1.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -m tls_inspector.reproduce_stage2 --output-dir reports\evidencia-etapa2-nueva
.\.venv\Scripts\python.exe -m tls_inspector validate-report reports\evidencia-etapa2-nueva\results.json
.\.venv\Scripts\python.exe -m tls_inspector validate-report reports\evidencia-etapa2-nueva\history-export.json
```

La reproducción realiza conexiones reales solo a loopback y detiene todos los servicios. Los certificados y servidores son educativos, no mediciones de terceros. El snapshot HTML conserva una vista estática con botones desactivados y el token omitido; no sustituye al panel vivo ni acredita prueba visual en navegador.

## Entregas y criterios de evidencia

| Etapa | Entregable y evidencia que debes mostrar | Limitaciones |
|---|---|---|
| 1, entregada | Arquitectura, ambos esquemas, CLI, JSON pasivo, captura manual, HTTP 302 conservado, HTTPS confiable, nombre incorrecto, CA rechazada, RSA y EC separados del intercambio, pruebas sin tráfico pasivo y bloqueo externo | Grupo TLS y firma del saludo no observados; Windows y conexión IPv6 real pendientes |
| 2, entregada | Mismo motor con adaptadores SSH/FTP/FTPS, panel loopback con tarjetas, inventario, historial SQLite, JSON/CSV; mostrar banner frente a transporte SSH completo, FTPS control y pruebas de CSV, HTML, Host/Origin y CSRF | SSH sin identidad validada ni algoritmos negociados expuestos por el adaptador; datos FTPS no observados; navegador visual, Excel y Windows pendientes |
| 3, pendiente | Evidencia PQC estructurada y contrastable, lectura local DNSSEC/OCSP/CRL/PCAP y sello temporal; casos sintéticos explícitos y pruebas de identificadores y procedencia | No consultas externas ni captura de terceros. No declarar cadena/estado/sello validado sin implementar y probar la verificación |

Los controles del panel y del CSV descritos arriba están implementados y tienen pruebas de integración HTTP y de contenido. No se ha ejecutado un navegador gráfico ni una hoja de cálculo real para esta entrega.

En etapa 3 se utilizarán mapas exactos de identificadores oficiales con procedencia y contexto del mensaje. Ejemplo conceptual: grupo **X25519MLKEM768 (IANA 4588 / 0x11EC)** seleccionado en ServerHello final + certificado RSA 2048 implica intercambio híbrido observado y evidencia de certificado clásico; no demuestra autenticación PQC. Ofrecer ese grupo en ClientHello o pedirlo en HelloRetryRequest no prueba selección final. El dato de `examples/passive.json` es inventado y esta entrega no lo asciende a «híbrido observado».

La firma de certificado del emisor, la clave pública de la hoja y la firma del saludo son campos distintos. ML-KEM es un mecanismo de encapsulación; ML-DSA es firma. Para SSH, los nombres de RFC 10042 se tratarán como identificadores completos, por ejemplo `mlkem768x25519-sha256`; RSA 2048 de host no define el intercambio de sesión.

Las ampliaciones deberán mostrar por separado: registro DNSSEC presente / cadena validada; respuesta OCSP o CRL disponible / firma, emisor, vigencia y estado verificados; hora local / sello validado con cadena TSA y vinculación al hash. Leer un PCAP no verifica automáticamente lo que contiene y TLS 1.3 cifra los certificados del saludo. No se implementan esas verificaciones en esta etapa.

## Estado de verificación

Resultados observados en Linux/WSL2 y Python 3.12: **37 pruebas aprobadas** (31 anteriores y 6 de inventario pendiente), ver `evidence/README.md`, `evidence/pending-inventory-tests.txt`, `evidence/linux-stage1/environment.json`, `evidence/linux-stage2/environment.json` e informes asociados. Los test de integración usan loopback real y una CA de práctica. Los de importación pasiva de CLI bloquean sockets y resolución DNS mediante mocks que fallan si se usan. En el panel se comprueba que sus peticiones de control locales no disparan una inspección de destinos importados.

Pendiente de probar: Windows 10/11 real, instalación de wheels Windows, almacén de CA de Windows, conexión real a `::1`, inspección visual/accesibilidad del panel en navegador y tratamiento CSV por Excel/LibreOffice. Pendiente de etapa 3: negociación híbrida real o sintética interpretada, DNSSEC, OCSP, CRL, PCAP y sellos. La validación sintáctica de `::1` sí tiene una prueba. No se usan tests omitidos para representar funciones inexistentes como aprobadas.

## Referencias y qué respaldan

- [RFC 8446, TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html): separación entre suite, key_share y firmas; ServerHello, HelloRetryRequest, Certificate y CertificateVerify. Respalda no deducir el grupo de la suite.
- [IANA TLS Parameters](https://www.iana.org/assignments/tls-parameters): identificadores de suites, Supported Groups y SignatureScheme. Incluye X25519MLKEM768 4588; una asignación no certifica el servicio ni acredita negociación.
- [NIST FIPS 203, ML-KEM](https://csrc.nist.gov/pubs/fips/203/final): define encapsulación de claves basada en retículos; no define firma de certificados.
- [NIST FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final): define firmas digitales basadas en retículos; no acredita que un servicio las use.
- [RFC 10042, ML-KEM híbrido para SSH](https://www.rfc-editor.org/rfc/rfc10042.html): nombres y construcción de intercambios híbridos SSH; referencia informativa para etapa 3.
- [Python ssl](https://docs.python.org/3.12/library/ssl.html): semántica de `CERT_REQUIRED`, `check_hostname`, SNI, suite y certificado del par; respalda la separación de cadena y nombre.
- [PyCA X.509](https://cryptography.io/en/51.0.1/x509/reference/): lectura PEM/DER, extensiones, fechas, claves y huellas.
- [service-identity API](https://service-identity.readthedocs.io/en/stable/api.html): comparación de nombre o IP con un certificado; documenta que esta función no comprueba la autoridad de certificación.
- [Paramiko Transport](https://docs.paramiko.org/en/stable/api/transport.html): transporte sobre un socket ya conectado, `start_client` previo a autenticación y `get_remote_server_key`; no confundir con listas ofrecidas de `SecurityOptions`.
- [Paramiko PKey](https://docs.paramiko.org/en/stable/api/keys.html): tipo, tamaño y huella SHA-256 de una clave pública de host, distintos del intercambio de sesión.
- [Python ftplib](https://docs.python.org/3.12/library/ftplib.html): parser de respuestas FTP y distinción del control FTPS respecto al canal de datos. El adaptador nunca llama `login` ni `prot_p`.
- [Python http.server](https://docs.python.org/3.12/library/http.server.html): servidor local y sus limitaciones; la documentación desaconseja usarlo en producción.

Las referencias se consultaron para esta entrega el 5 de diciembre de 2026; las páginas NIST también enlazan notas de posibles erratas. No se incluye validación FIPS de este programa.
