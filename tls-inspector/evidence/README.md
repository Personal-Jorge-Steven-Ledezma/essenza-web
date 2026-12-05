# Evidencia de las etapas 1 y 2

## Interfaz 1.7.2 · Referencia visual del usuario

Las 68 pruebas de esta entrega también pasaron en runners Ubuntu, Windows y macOS para `dd75e58`. El enlace de CI y las conclusiones por plataforma están en `ui-reference-browser.json`. La revisión de navegador es Chromium headless en Linux con tamaños de escritorio/móvil emulado, independiente de la suite multiplataforma.

`ui-reference-tests.txt` registra 68 pruebas locales aprobadas. Las cuatro nuevas comprueban estructura y asociaciones accesibles de pestañas, campos de destino solo de lectura, persistencia y escape del operador declarado, preferencias de descarga y rechazo de metadatos manipulados antes de conectar.

`ui-reference-browser.json` documenta la revisión real con Chromium headless: siete pestañas, selección del servicio sin enviar una inspección, teclado, enlaces con fragmento, escritorio 1440×1080 y móvil emulado 390×844 sin desbordamiento horizontal. No hubo errores de navegador ni peticiones externas. Se corrigió la pérdida de foco al navegar con teclado. Las capturas son `ui-reference-desktop.png` y `ui-reference-mobile.png`; el panel sigue conservando 54 entradas pendientes. La captura original del profesor solo se utilizó como referencia visual, sin solicitar ni usar su código o instalador.

El script reproducible está en `../scripts/check_ui_browser.py`; usa herramientas de desarrollo opcionales. No se modificó el historial ni se contactaron destinos importados durante la revisión del navegador. La instalación física en cada plataforma y la accesibilidad manual con tecnologías de apoyo siguen siendo comprobaciones distintas.

## Actualización 1.7.1 · Historias implementadas y despliegue local

También pasó la misma suite en runners Ubuntu, Windows y macOS, commit `e3f2723`. `user-stories-ci.json` conserva el enlace y las conclusiones por sistema. Se corrigieron los fallos detectados de cierre de SQLite, resolución implícita del nombre local en SMTP y cierre TCP del servidor SSH sintético; dos ejecuciones del commit final aprobaron los tres sistemas. Las validaciones de instalación completa e interfaz gráfica en equipos del usuario siguen pendientes.

La suite actual contiene **64 pruebas aprobadas**; ejecución registrada en `user-stories-tests.txt`. Incluye los casos anteriores y las nuevas funciones de paquetes, comparación, CBOM, ciclo de vida, correo STARTTLS, escenarios PQC y lectores de archivos locales. `pip check` no encontró inconsistencias. La sintaxis del JavaScript se comprobó con `node --check`. Los conteos de las secciones posteriores corresponden a ejecuciones históricas anteriores.

`user-stories-deployment.json` registra la comprobación HTTP real del panel 1.7.1 en `127.0.0.1:8766`: Acerca de y versión coincidentes, 54 entradas conservadas y pendientes, CBOM validado con el esquema oficial local y descarga de una sesión ZIP con manifiesto correcto. No se contactaron las URL del inventario. El ZIP de muestra y el respaldo previo de SQLite permanecen en `reports/`, ignorado por Git.

El cierre se probó en una instancia temporal: liberó el puerto y conservó vivo un servicio ajeno. La instancia desplegada queda activa para el usuario. Los instaladores se probaron en su fase de copia/migración a una carpeta temporal; los accesos nativos y la instalación completa Windows/macOS no se ejecutaron. La revisión visual en navegador también está pendiente. Consulta `../ESTADO_IMPLEMENTACION.md` para la cobertura y las limitaciones por historia.

## Actualización: listado pasivo del usuario

Las **37 pruebas actuales** pasaron; ejecución registrada en `pending-inventory-tests.txt`. Las seis nuevas comprueban conservación de las 54 URL, importación con sockets/DNS bloqueados, ausencia de una fecha de medición inventada, rechazo de observaciones sin fecha, persistencia/presentación de registros pendientes y evidencia fechada de fuente con IP desconocida.

Se importó `examples/colombia-targets.json` al historial local `reports/history.sqlite3`, con salida `reports/colombia-pasivo.json`, manteniendo sockets y DNS bloqueados también durante esa importación real. Se validó el informe contra el esquema actualizado, al igual que los informes históricos de las etapas 1 y 2. Las 54 entradas quedan pendientes de evidencia, con IP y fecha de observación desconocidas. No se consultaron dominios ni se modificaron los permisos de laboratorio.

`reports/` contiene datos locales ignorados por Git. El JSON de entrada versionable está en `examples/colombia-targets.json`; repetir su importación añade nuevos registros al historial, por lo que no es necesario volver a importarlo en este entorno para verlo en el panel.

## Etapa 2, evidencia previa conservada

Se aprobaron **31 pruebas** (12 de etapa 1 y 19 de etapa 2) en Linux/WSL2 con Python 3.12.3. El registro de ejecución se conserva en `linux-stage2/tests.txt`. Se ejecutó además `pip check` sin inconsistencias y se validaron `results.json` e `history-export.json` contra el esquema local. No se ejecutaron Windows, navegador gráfico ni Excel/LibreOffice.

`linux-stage2/environment.json` registra versiones y plataforma. Los estados esperados de `results.json`, en orden, son:

| Índice | Caso | Resultado |
|---|---|---|
| 0 | SSH normal antes de autenticar | Banner anunciado, transporte completo, clave de host RSA 2048 y huella recibida; sin autenticación ni canales; intercambio y firma negociados no observados |
| 1 | SSH que solo envía banner y cierra | Banner conservado; transporte fallido, clave e intercambio no observados |
| 2 | FTP | Saludo multilínea recibido; ningún comando enviado |
| 3 | FTPS explícito confiable | Solo AUTH TLS; control con TLS, cadena validada y nombre coincidente; canal de datos no observado |
| 4 | FTPS con nombre incorrecto | Cadena validada, nombre no coincide y resultado fallido |
| 5 | FTPS con CA distinta | Cadena fallida con motivo, sin certificado ni reintento inseguro |

`panel-evidence.json` conserva estados HTTP observados: página 200, importación pasiva 303, Host ajeno 403, token incorrecto 403 y descarga CSV 200. Incluye las trazas de comandos/intentos de autenticación del laboratorio: vacías para SSH/FTP y únicamente `AUTH TLS` para FTPS. La exportación CSV contiene un banner sintético `=1+1` neutralizado con apóstrofo.

`history-export.json` y `history-export.csv` proceden del mismo historial temporal compartido por el panel y el motor. Incluyen los seis resultados de protocolos y dos registros importados sintéticos. `panel-snapshot.html` es una vista estática de la respuesta real con token omitido y botones desactivados; los assets locales asociados permiten inspeccionar su diseño. No es una sesión operativa ni una prueba visual ejecutada en navegador.

Los certificados y la clave de host **pública** asociados permiten contrastar huellas sin red:

```text
ssh-keygen -lf evidence/linux-stage2/ssh-host.pub -E sha256
openssl x509 -in evidence/linux-stage2/rsa.pem -noout -fingerprint -sha256
```

Ambos comandos se ejecutaron para esta entrega; las huellas coinciden con los informes. La PKI, clave de host y servicios son de práctica, con conexiones reales a loopback. No se conservaron claves privadas, credenciales, base SQLite temporal ni token válido del panel.

Las pruebas adicionales cubren rechazo de destinos del panel fuera de loopback, Host/Origin/CSRF y solicitudes entre sitios, bloqueo de acciones simultáneas, solo un servicio configurado por acción, GET sin inspección, captura manual/importación sin inspeccionar destinos, escape HTML, exportación CSV contra fórmulas con espacios y controles Unicode, persistencia y transacciones atómicas.

Para repetir, usa un directorio nuevo:

```text
python -m unittest discover -s tests -v
python -m tls_inspector.reproduce_stage2 --output-dir reports/evidencia-etapa2-nueva
python -m tls_inspector validate-report reports/evidencia-etapa2-nueva/results.json
python -m tls_inspector validate-report reports/evidencia-etapa2-nueva/history-export.json
```

Pendiente: Windows 10/11 real, conexión IPv6 real, revisión visual/accesibilidad en navegador, apertura CSV en Excel/LibreOffice y etapa 3 (PQC contextual, DNSSEC/OCSP/CRL/PCAP/sello). Los valores negociados SSH que el adaptador no expone siguen como **no observado**.

## Etapa 1, evidencia conservada de la primera entrega

Verificación ejecutada el 5 de diciembre de 2026 en Linux, Python 3.12.3. La plataforma y versiones precisas se conservan en `linux-stage1/environment.json`. **Windows 10/11 no se ejecutó**.

Comprobaciones ejecutadas satisfactoriamente:

```text
python -m unittest discover -s tests -v
Ran 12 tests
OK

python -m tls_inspector.reproduce --output-dir evidence/linux-stage1
Evidencia guardada en evidence/linux-stage1; contiene únicamente certificados públicos e informes.

python -m tls_inspector validate-report evidence/linux-stage1/results.json
Informe válido según el esquema; esto no valida su contenido criptográfico.

pip check
No broken requirements found.
```

Las pruebas de socket necesitaron ejecución fuera del sandbox porque este bloquea sockets incluso en loopback. Las pruebas pasivas también pasaron dentro del sandbox. No se contactaron destinos de inventario ni se usó Shodan; la instalación de dependencias sí descargó paquetes desde PyPI.

## Cómo leer `linux-stage1/results.json`

| Índice del array | Ejercicio | Resultado comprobado |
|---|---|---|
| 0 | HTTP real loopback, Location externo ficticio | HTTP permanece HTTP, código 302, TLS ausente, sin seguir Location |
| 1 | HTTPS con hoja RSA 2048 y CA educativa EC | Cadena validada, nombre coincide, suite y versión negociadas; grupo y firma del saludo no observados |
| 2 | Misma PKI, nombre `otro.test` | Cadena validada, nombre no coincide, estado fallido, sin petición HTTP |
| 3 | CA distinta de la del servicio | Cadena fallida con motivo OpenSSL, nombre/certificado no observados, sin reintento inseguro |
| 4 | HTTPS con hoja EC P-256 | Clave EC 256 registrada; grupo de sesión no observado |
| 5 | Importación sintética con nombre de grupo híbrido y clave RSA | Valores sintéticos, sin negociación local ni clasificación como híbrido observado |
| 6 | Importación HTTP sintética | Protocolo HTTP y cabecera Location conservados como datos |

Los certificados públicos `ca.pem`, `rsa.pem` y `ecdsa.pem` corresponden a esta ejecución. La CA y hojas son de práctica, válidas siete días desde su generación. Las claves privadas se eliminaron al terminar el directorio temporal. La evidencia documenta una observación histórica, no garantiza que el certificado siga vigente cuando se lea.

Las huellas se pueden contrastar con `openssl x509 -in evidence/linux-stage1/rsa.pem -noout -fingerprint -sha256`. La hora UTC refleja el reloj local y no un sello temporal autenticado. Los artefactos no están firmados; el esquema no autentica ni certifica el informe.

Las doce pruebas verifican: HTTP sin promoción ni redirección; TLS válido y separación clave/firma; nombre incorrecto; CA no confiable sin reintento; clave EC sin inferir intercambio; certificado offline sin confianza implícita; importación sin socket/DNS; Shodan como fuente; bloqueo externo/rangos/listas y permisos; rechazo de URL con secretos/campos desconocidos/fecha sin zona; CLI y no sobrescritura; SNI recibido por el servidor con destino loopback fijo.

En aquella entrega quedaban pendientes CSV, HTML, SSH/FTP/FTPS y etapa 3. La sección de etapa 2 documenta cuáles se implementaron y comprobaron después; las ampliaciones de etapa 3 siguen pendientes.
