# Plan de implementación de las historias de usuario

Actualización: el desarrollo posterior a esta priorización se documenta en [Estado de implementación](ESTADO_IMPLEMENTACION.md), con funciones implementadas y límites comprobados. Las tablas siguientes son la revisión inicial y no deben usarse como estado actual de disponibilidad.

Revisión: 5 de diciembre de 2026. Base de código: `6d23484`, TLS Inspector 1.7.0 · Edición educativa. Estado del documento: **priorización propuesta; las tareas pendientes no están implementadas**.

## Decisión y alcance

Implementar primero una aplicación local fácil de identificar, cerrar y verificar; después completar la conservación de evidencia y la interoperabilidad; finalmente incorporar interpretación poscuántica sustentada en evidencia y ampliaciones de laboratorio.

La fuente revisada es `Historia de usuario — Creación de TLS Inspector CLAUDE.md`, facilitada desde el equipo del usuario. Su SHA-256 es `541dad6125c07876fb98e101071462c3ac0e282b698558881b570aeab6f76312`. El original se conserva intacto. Sus versiones 1.0–1.6 y estados «validado» describen otro desarrollo: no prueban funciones ni plataformas de esta implementación.

Prevalece el encargo de la edición educativa: inventario pasivo sin tráfico; conexiones manuales a un único servicio permitido en `127.0.0.1` o `::1`; panel en loopback; sin autenticación de usuario, transferencias, puntuaciones ni criptografía propia. Las 54 URL del usuario siguen como destinos pasivos pendientes de evidencia. Este plan no autoriza conectarse a ellas.

**Prioridades:** P0 = base de la siguiente entrega; P1 = evidencia y distribución; P2 = ampliaciones que dependen de esa base; P3 = funciones condicionadas a soporte y verificación adicionales. La prioridad corresponde a trabajo de producto, no a una calificación criptográfica. Los tamaños son relativos: pequeño, mediano o grande; no son promesas de fechas.

## Punto de partida comprobado

Hay CLI (interfaz de línea de comandos), panel local, importación/captura pasiva, HTTP/HTTPS, SSH antes de autenticar, FTP y FTPS explícito solo para el control, lectura X.509, historial SQLite y exportaciones JSON/CSV. La cadena de confianza y el nombre se verifican por separado. El grupo de intercambio y la firma del saludo siguen sin observarse cuando el adaptador no los expone.

El registro `evidence/pending-inventory-tests.txt` documenta 37 pruebas aprobadas en Linux/WSL2 y Python 3.12.3. Los informes de ejecución se encuentran en `evidence/`. No se ejecutaron nuevamente para este trabajo, que solo cambia documentación. Windows nativo, macOS, revisión visual del navegador y apertura en una hoja de cálculo real siguen pendientes. Ejecutar WSL2 no equivale a probar Windows nativo.

## Revisión de las diez historias

| Historia | Estado en este código | Prioridad y adaptación |
|---|---|---|
| HU-01 · Certificado y conexión | Parcial: versión/suite TLS, certificado, SAN, clave y firma del emisor; cadena/nombre separados. Sin grupo ni firma del saludo observados | P0: conservar estos resultados y sus límites. Eliminar A+–F y F/T. Grupo desconocido permanece desconocido. DV/OV/EV se pospone hasta tener una política documentada; exponer OID sin deducir categoría por emisor o nombre |
| HU-02 · Instalación | Hay instrucciones PowerShell y dependencias fijadas; no hay instalador, aplicación macOS ni actualización probada | P0 para pruebas multiplataforma; P1 para lanzadores e instalación reproducible, actualización y conservación de datos. No imponer Python 3.14/OpenSSL 3.5 sin evaluar compatibilidad |
| HU-03 · Inventario y CBOM | Parcial: observación de una sesión y exportación propia JSON/CSV. Sin CBOM, correo STARTTLS ni enumeración completa | P1: CBOM CycloneDX 1.6 de lo realmente observado. P2: correo local. Enumerar todo lo aceptado y el orden del servidor queda fuera de una única conexión normal |
| HU-04 · Preparación PQC | Parcial: reconoce claves clásicas de certificado/host; el ejemplo híbrido es sintético y no se interpreta como negociación local | P2: dos resultados independientes, intercambio y autenticación. Sustituir «Protegida/Expuesta» por clasificación basada en evidencia; sin certificación. Perfiles y plazos versionados, Mosca como escenario con supuestos |
| HU-05 · Evidencia e historial | Parcial: historial SQLite, exportaciones y evidencias de las demostraciones; sin carpeta automática por inspección ni verificador de manifiesto | P1: artefactos públicos por sesión, manifiesto, verificación local y ZIP. Distinguir integridad de autenticidad; no afirmar valor probatorio automático |
| HU-06 · Ayuda y comparación | Historial disponible; sin comparación ni recomendaciones por plataforma | P1 para comparar evidencia equivalente. P3 para guías verificadas por producto/versión, con revisión manual, prerrequisitos y reversión; un banner no identifica con certeza la plataforma |
| HU-07 · Laboratorio | Parcial: servicios clásicos locales iniciados por CLI, PKI educativa RSA/EC y servidores SSH/FTP/FTPS | P0: definir propiedad y ciclo de vida de instancias. P2: perfiles reproducibles y casos sintéticos PQC. Laboratorio PQC real condicionado a bibliotecas compatibles. Claves privadas separadas de informes |
| HU-08 · Cierre real | Solo Ctrl+C; sin botón, registro de instancias ni comprobación de cierre desde el panel | P0: detener únicamente recursos propios y liberar el puerto. No buscar ni matar procesos por nombre o fragmentos de línea de comandos |
| HU-09 · Acerca de | Versión visible, pero repetida en varias cadenas; sin sección Acerca de, glosario ni diagnóstico | P0: una fuente de versión, explicación del método, siglas, capacidades y límites por plataforma |
| HU-10 · Descarga completa | Descargas manuales JSON/CSV; sin preferencias, ZIP por sesión, OCSP/CRL, PCAP ni sello verificado | P1: selección recordada y descarga explícita de evidencia disponible. P2/P3: lectura y posterior verificación de archivos locales. Sin solicitudes externas ni captura de terceros |

## Correcciones necesarias antes de convertir el texto en requisitos

| Propuesta del original | Requisito de la edición educativa |
|---|---|
| Escribir un dominio y escanearlo; plataformas de red reales | Registrar dominios como datos pasivos; el motor activo conserva la lista explícita de servicios loopback |
| Lista completa de versiones, suites, grupos y su orden | Una sesión muestra su negociación observable; no demuestra todas las capacidades del servidor. No automatizar pruebas repetidas de combinaciones |
| Grupo deducido o ClientHello construido a medida | Usar APIs públicas de bibliotecas mantenidas o lectura local con analizadores existentes. No construir un cliente TLS ni primitivas propios |
| Grupo ofrecido o solicitado durante reintento equivale a negociado | Exigir selección en ServerHello final o evidencia equivalente del backend, conservando mensaje y procedencia |
| X25519MLKEM768 implica «Protegida» | Evidencia de intercambio híbrido, cuando existe; certificado y firma del saludo se evalúan por separado. No expresa garantía de seguridad total |
| Un perfil CNSA se satisface por nombre de grupo híbrido | Comparación técnica con una referencia y versión concretas, sin emitir certificación ni asumir equivalencia de perfiles |
| Hash y cadena de custodia textual prueban origen y tiempo | Verificación de integridad local con límites explícitos; un manifiesto también puede ser sustituido. Hora local y sello validado son estados diferentes |
| Regenerar toda la evidencia antigua | Exportar los datos originales conservados. Si falta certificado, cadena o captura, declararlo ausente; no reconectar ni fabricar evidencia histórica |
| Descargar claves privadas junto con evidencia | El ZIP de evidencia excluye claves y credenciales. Una futura entrega de claves de laboratorio, si se decide implementarla, tendrá un flujo separado y explícito |
| OCSP/CRL y TSA públicas automáticos | Leer archivos proporcionados localmente. Los enlaces del certificado se muestran como datos y nunca se consultan automáticamente |
| Captura automática del saludo | Resumir un PCAP local aportado por el docente. No capturar interfaces ni tráfico de terceros |
| «Validado» heredado del documento y entrega simultánea sin pruebas | Evidencia por sistema operativo, versión de Python, backend y arquitectura; el estado permanece pendiente donde no se ejecutó |

## Trabajo ordenado y dependencias

### Entrega A · Base operativa y verificable

| Orden / ID | Trabajo | Historias | Dependencia | Tamaño |
|---|---|---|---|---|
| 1 / A1 | Fuente única de versión, Acerca de, glosario, diagnóstico y límites visibles | HU-09, HU-01 | Base actual | Pequeño |
| 2 / A2 | Ciclo de vida de instancias, límite total de inspección y cierre del panel | HU-08, HU-07 | A1 | Mediano |
| 3 / A3 | Pruebas automatizadas en Windows, macOS y Linux, revisión manual mínima por plataforma | HU-02 y definición de terminado | Base actual; cierre después de A2 | Mediano |

**A1 — aceptación:** dado CLI/panel/informe, al consultar la versión se obtiene el mismo identificador completo. Acerca de explica origen de datos, estados «no observado», algoritmos separados y referencias. Las siglas de la interfaz visible se expanden en su primera aparición y tienen glosario. Los nombres de campos y los identificadores oficiales de algoritmos no se traducen ni se modifican. El diagnóstico muestra backend de `ssl`, backend criptográfico de PyCA por separado, sistema, versión de Python, capacidades efectivas y recursos propios, sin secretos ni rutas personales innecesarias.

**A2 — aceptación:** dado el panel, al pulsar «Cerrar TLS Inspector» mediante POST con las protecciones actuales, se rechazan nuevas acciones, se finaliza/cancela la inspección propia y se libera su puerto en menos de 15 segundos en una prueba controlada. Se envía primero «cierre solicitado»; no se anuncia éxito solo por responder al POST. La prueba posterior comprueba puerto y recursos propios; se conserva la política sin caché. Un servicio ajeno que ocupa otro puerto permanece vivo.

Hoy los laboratorios se abren por CLI como procesos independientes: el panel no es su dueño. A2 no los mata. Para cerrar también futuros laboratorios gestionados por el panel, crear un registro de objetos o manejadores de procesos creados por esa instancia, con identidad de sesión y gestión de cierre. No basarse solo en PID reutilizable, nombre `python` o búsqueda de argumentos. `runtime.py` sería el nuevo módulo compartido; `engine.py` necesitará un límite total de operación, porque un timeout por lectura no garantiza el cierre en 15 segundos frente a un servicio lento.

**A3 — aceptación:** la integración continua ejecuta la suite existente y las pruebas nuevas en los tres sistemas, con dependencias fijadas y fallos visibles. Se comprueban ocupación del puerto, inicio/cierre, persistencia, importación pasiva y exportación. Windows incluye una prueba de exclusividad de puerto adecuada a su API de sockets. La revisión manual usa Windows nativo, macOS y Linux; prueba navegación, archivo local, exportación y cierre. Construir paquetes en un runner no equivale a validar un instalador en el equipo del usuario. No se detiene el panel que el usuario tiene abierto para estas pruebas.

La automatización se añadirá con filtros de rutas para `tls-inspector/**`, preservando el flujo de despliegue de la web existente en este repositorio. Mientras una plataforma no tenga evidencia, no se marca la historia completa en ella.

### Entrega B · Evidencia portable, comparación y distribución

| Orden / ID | Trabajo | Historias | Dependencia | Tamaño |
|---|---|---|---|---|
| 4 / B1 | Guardar artefactos públicos originales por sesión y verificar manifiesto | HU-05 | A1 | Mediano |
| 5 / B2 | ZIP por sesión, informe HTML seguro y selección recordada de categorías | HU-10, HU-05 | B1 | Mediano |
| 6 / B3 | Comparación del historial con procedencia y contexto | HU-06 | B1 y modelo actual | Mediano |
| 7 / B4 | Exportador CBOM CycloneDX 1.6 validado localmente | HU-03 | B1 | Mediano |
| 8 / B5 | Lanzadores, instalación/actualización y conservación de datos por plataforma | HU-02 | A2, A3, B1, B2 | Grande |

**B1 — aceptación:** cada inspección o importación conserva su UUID, datos estructurados, fuente y tiempos conocidos. Se guardan los bytes del certificado público recibido cuando están disponibles; la cadena solo si una API pública la proporciona. Certificados, respuestas o capturas ausentes se enumeran como tales. En un fallo de confianza no se inicia una conexión insegura para recuperarlos. Las escrituras son atómicas y un fallo de disco se muestra sin declarar evidencia guardada. El manifiesto usa `hashlib` y rutas relativas controladas; una alteración, ausencia o ruta maliciosa provoca rechazo del verificador.

Propuesta de carpeta, sin claves privadas: `sesiones/<uuid>/resultado.json`, `certificado.pem` cuando exista, `informe.html` y `MANIFIESTO-SHA256.txt`. El registro de eventos conservará creación/exportaciones conocidas sin llamarse una cadena de custodia certificada. La autenticidad del manifiesto y el tiempo verificado siguen siendo capacidades separadas.

**B2 — aceptación:** el usuario puede descargar el ZIP de una sesión sin contactar el destino. El contenido coincide con el manifiesto y no contiene claves, credenciales ni rutas externas. Los datos de HTML y las celdas CSV mantienen las protecciones actuales. Las categorías disponibles vienen seleccionadas y se recuerda la preferencia local; las no implementadas se muestran como no disponibles. Se conserva un botón explícito de descarga; cualquier descarga automática futura será una preferencia del usuario. Las sesiones antiguas solo exportan lo conservado, identificando las ausencias.

**B3 — aceptación:** elegir dos registros no genera tráfico. Se muestran valores anteriores/nuevos, fuente, fecha y nivel, distinguiendo cambio, ausencia y falta de comparabilidad. La identidad de destino y el contexto incluyen protocolo, IP/puerto y nombre esperado TLS cuando existan. Una importación pasiva no se compara como si fuera una negociación propia; una CA de confianza o backend distintos se señalan. No se declara «mejoró» por tener una clave mayor ni se interpreta desaparecer un dato como mejora.

**B4 — aceptación:** el CBOM (lista de materiales criptográficos) usa el esquema oficial CycloneDX 1.6 almacenado localmente con sus referencias y procedencia. Se valida sin resolver recursos de Internet. Conserva evidencia y procedencia mediante propiedades compatibles con el esquema; no inventa suites admitidas, componentes del origen, algoritmos desconocidos ni cadena validada. Cada elemento apunta al registro de evidencia original. Un inventario de la sesión observada no se presenta como inventario completo del servidor. Un archivo JSON propio no se renombra «CycloneDX» sin conversión y validación.

**B5 — aceptación:** instalación limpia y actualización funcionan con permisos de usuario en cada plataforma probada; al cambiar el directorio de lanzamiento se sigue encontrando el mismo historial. La migración desde `reports/history.sqlite3` tiene copia de respaldo y no sobrescribe datos. Se separa instalación de dependencias —que puede requerir red— de la operación pasiva/offline del producto. Los accesos directos se prueban en el sistema real. La disponibilidad de wheels se comprueba por Python/arquitectura; no se heredan afirmaciones del original sobre Mac Intel. La firma/notarización se deja como tarea independiente si no existen certificados de distribución.

### Entrega C · Interpretación PQC y ampliaciones locales

| Orden / ID | Trabajo | Historias | Dependencia | Tamaño |
|---|---|---|---|---|
| 9 / C1 | Interpretación PQC con identificadores exactos y evidencia estructurada | HU-04 | B1, A3 | Grande |
| 10 / C2 | Perfiles de laboratorio y antes/después, primero sintéticos | HU-07 | A2, C1 | Mediano; grande para PQC real |
| 11 / C3 | Lectura local de DNSSEC, OCSP, CRL, PCAP y sello temporal | HU-10 | B1, B2 | Grande; dividir por formato |
| 12 / C4 | SMTP/IMAP STARTTLS, una sesión de laboratorio por vez | HU-03 | A2, A3 y adaptadores TLS existentes | Mediano |
| 13 / C5 | Verificación criptográfica real de evidencias locales | HU-10 | C3 y bibliotecas apropiadas | Grande; dividir por verificador |
| 14 / C6 | Guías de migración y escenarios de priorización | HU-04, HU-06 | C1, B3 y documentación específica de producto | Grande; dividir por plataforma |

**C1 — aceptación:** un caso sintético de grupo final X25519MLKEM768 con certificado RSA 2048 produce intercambio híbrido y evidencia de autenticación clásica, conservando su marca sintética; nunca negociación local. Un registro importado queda asociado a la fuente. Solo se marca negociación propia cuando el adaptador realmente la observa. Casos de grupo solo ofrecido, HelloRetryRequest, identificador desconocido o nombre parecido no producen un resultado híbrido observado. Se guardan grupo, suite, clave de hoja/host, firma del emisor y firma del saludo por separado. La ausencia de evidencia de autenticación PQC no demuestra que el servicio no la soporte. No se usan notas ni etiquetas absolutas de seguridad.

Antes de C1, seleccionar una biblioteca o API pública capaz de exponer el grupo final de una conexión normal, mediante una prueba pequeña de capacidad. Si no existe soporte reproducible en una plataforma, mantener «no observado» y utilizar un archivo sintético explícito para enseñanza. No sustituirlo por ClientHello, parser TLS o cliente criptográfico escrito desde cero. No es requisito que todos los backends negocien PQC real para poder entregar los casos sintéticos.

**C2 — aceptación:** perfiles locales declarados, uno activo por acción y puertos permitidos expresamente. No se abren de golpe los puertos 9601–9605. El gestor controla solamente recursos creados por él. Los perfiles que no soporta el backend aparecen no disponibles o como demostración sintética; no se presentan como servidores reales. Se separa el flujo de PKI privada del ZIP de evidencia pública.

**C3/C5 — aceptación:** cada formato tiene una entrega independiente con fixtures válidos, alterados, vencidos y no verificables. Se diferencia registro DNSSEC presente/cadena validada; OCSP o CRL disponible/estado verificado; fecha local/sello validado. Para un sello se necesita vincular el hash al token, verificar firma y cadena de la TSA, política y tiempos; si no se implementa, el estado dice «no verificado». No se consultan direcciones AIA, CRL, DNS ni TSA externas. El PCAP es un archivo proporcionado, con límites de tamaño y un analizador mantenido; no se promete extraer certificados cifrados de TLS 1.3 sin el material necesario. No se importan secretos de sesión al informe.

**C4 — aceptación:** ampliación explícita de configuración, servicios sintéticos SMTP/IMAP en loopback, negociación STARTTLS normal sin credenciales, sin continuar en claro cuando se exige TLS y falla, y sin reconectar a otros destinos. Mantener estos adaptadores separados de FTP/FTPS.

**C6 — aceptación:** guías editables con producto y versión confirmados por el usuario, referencia oficial, compatibilidad, verificación local y reversión. Un banner solo constituye un indicio. No hay aplicación automática a MikroTik, Cisco, Fortinet u otros equipos. La desigualdad de Mosca puede mostrarse como cálculo de escenarios con X, Y y Z aportados, unidades, supuestos e incertidumbre; no como fecha predicha de un ordenador cuántico ni puntaje del servicio.

## Referencias que requieren corregir o versionar

1. El [registro NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) identifica una publicación final de octubre de 2026; el [borrador de 2024](https://csrc.nist.gov/pubs/ir/8547/ipd) figura sustituido. Antes de programar fechas, extraer reglas concretas de la versión elegida, con alcance y fuente. No copiar el resumen de plazos del archivo como una obligación universal aplicable a todos los destinos.
2. El [perfil TLS CNSA 2.0, revisión 06](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-06) es un Internet-Draft, no un estándar IETF. Describe ML-KEM-1024 y ML-DSA-87; no justifica equiparar cualquier grupo híbrido con cumplimiento CNSA. Cualquier comparación futura debe declarar versión y alcance, sin certificación.
3. [IANA TLS Parameters](https://www.iana.org/assignments/tls-parameters) proporciona identificadores oficiales. Una asignación no prueba que el servicio los ofrezca ni los negocie. C1 usará igualdad exacta y contexto del mensaje.
4. [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) define el contrato de exportación requerido por la historia. Conservar la versión 1.6 elegida y validarla; una actualización a otra versión sería una decisión separada.
5. [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161.html) define solicitudes y tokens de sello temporal. Guardar fecha y SHA-256 no implementa ese protocolo ni verifica un token. La ampliación se limita a archivos locales.

Referencias consultadas para priorización el 5 de diciembre de 2026. Estas consultas documentales no se dirigieron a las 54 URL del inventario.

## Qué significa terminar una entrega

- Función implementada, interfaz y CLI coherentes, documentación y esquema actualizados cuando corresponda; versión de producto centralizada y versión de esquema gestionada por separado.
- Pruebas de aceptación de esa función y regresiones apropiadas aprobadas; no basta con reutilizar el conteo histórico de 37 pruebas para funcionalidades nuevas.
- Casos sintéticos, importados, observados y verificados diferenciados, incluidos errores y datos ausentes. No se rellenan mediciones con fechas de importación.
- Evidencia por plataforma y arquitectura. Si falta un entorno real, la función puede estar implementada con validación pendiente; no se declara terminada en ese sistema.
- Persistencia y restauración probadas; evidencia y paquetes sin claves privadas, credenciales ni tokens. Conservación del inventario de 54 destinos y de sus estados pendientes.
- El cierre y las pruebas no interfieren con aplicaciones ajenas ni amplían la política de destinos. Las extensiones activas conservan loopback y ejecución manual.

**Primer bloque ejecutable recomendado:** A1, A2 y A3. Después, B1 y B2. No empezar por escanear sitios externos, construir TLS propio o emitir evaluaciones PQC sin evidencia observable.
