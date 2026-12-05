"""Panel por tareas, inspirado en una consola de laboratorio local."""
import html
import json

from . import __version__
from .about import GLOSSARY, diagnostics
from .bundles import CATEGORIES


def esc(value):
    return html.escape(str(value), quote=True)


def evidence_choices(selected):
    options = {
        "certificate": ("Certificado público", "PEM y datos X.509, si se conservaron."),
        "json": ("Inventario estructurado", "JSON con valores, fuente y nivel de evidencia."),
        "csv": ("Inventario para hoja de cálculo", "CSV protegido contra fórmulas."),
        "html": ("Informe HTML", "Informe de la sesión para lectura local."),
        "cbom": ("Materiales criptográficos", "CBOM en formato CycloneDX 1.6."),
    }
    return ''.join(f'''<label class="evidence-choice"><input type="checkbox" name="category_{name}" value="1" data-evidence-choice {"checked" if name in selected else ""}><span><strong>{label}</strong><small>{description}</small></span></label>''' for name, (label, description) in options.items())


def render_dashboard(services, history, token, runtime, render_records):
    csrf = f'<input type="hidden" name="csrf" value="{esc(token)}">'
    records = history.list(limit=200)
    inventory = history.list(mode="passive", limit=200)
    selected = history.preference()
    total = len(history.list())
    pending = sum(r['status'] == 'pendiente de evidencia' for r in inventory)
    tabs = [("inspeccionar", "Inspeccionar"), ("inventario", "Inventario pasivo"), ("historial", "Historial"),
            ("comparar", "Comparar"), ("laboratorio", "Laboratorio"), ("configuracion", "Configuración"), ("acerca", "Acerca de")]
    navigation = ''.join(f'<a id="tab-{key}" class="tab-link" href="#{key}" role="tab" aria-controls="{key}" aria-selected="{str(index == 0).lower()}" tabindex="{0 if index == 0 else -1}">{label}</a>' for index, (key, label) in enumerate(tabs))
    session_options = ''.join(f'<option value="{r["id"]}">{esc(r["target"].get("name") or r["target"].get("url") or r["target"].get("ip") or r["target"].get("file"))} · {esc(r["status"])} · {esc(r["id"][:8])}</option>' for r in records)
    default_id = "https-local" if "https-local" in services else next(iter(services), "")
    default = services.get(default_id, {})

    def endpoint(service):
        address = service.get('ip', '')
        if ':' in address:
            address = '[' + address + ']'
        return f"{service.get('protocol', '')}://{address}:{service.get('port', '')}/" if service else ''

    service_options = ''.join(f'''<option value="{esc(key)}" data-url="{esc(endpoint(service))}" data-protocol="{esc(service['protocol'].upper())}" data-port="{service['port']}" data-sni="{esc(service.get('expected_name', 'No aplica'))}" {"selected" if key == default_id else ""}>{esc(key)} · {esc(endpoint(service))}</option>''' for key, service in services.items())
    choices = evidence_choices(selected)
    inspect_panel = f'''<div class="intro card"><div><p class="eyebrow">INSPECCIÓN DE LABORATORIO</p><h2>Identifica la criptografía de un servicio local</h2><p>Observa la conexión, revisa el certificado y conserva evidencia con su procedencia.</p></div><aside class="scope"><strong>ALCANCE</strong><p>Una conexión manual a 127.0.0.1 o ::1. Los sitios externos se registran como inventario pasivo.</p></aside></div>
      <form method="post" action="/inspect" class="card inspect-form" data-requires-evidence>{csrf}<input type="hidden" name="export_preferences" value="1">
      <label for="scan-service">Servicio permitido</label><select id="scan-service" name="service_id" required>{service_options or '<option value="">Sin servicios configurados</option>'}</select>
      <label for="scan-target">Objetivo</label><input id="scan-target" value="{esc(endpoint(default))}" readonly aria-describedby="target-help">
      <p id="target-help" class="field-hint">Destino de la configuración local. Para registrar un dominio externo, usa <a href="#inventario">Inventario pasivo</a>.</p>
      <div class="pair"><label>Protocolo<input id="scan-protocol" value="{esc(default.get('protocol', '').upper())}" readonly></label><label>Puerto<input id="scan-port" value="{esc(default.get('port', ''))}" readonly></label></div>
      <div class="pair"><label>Nombre esperado TLS (SNI)<input id="scan-sni" value="{esc(default.get('expected_name', 'No aplica'))}" readonly></label><label>Operador <span class="optional">opcional</span><input name="operator" maxlength="80" autocomplete="name" placeholder="Tu nombre o identificador"></label></div>
      <fieldset class="evidence-fieldset"><legend>Evidencias para descargar <span>se recuerda tu selección</span></legend><div class="evidence-grid">{choices}</div>
      <p class="field-hint">El historial conserva la sesión completa. Esta selección se usa en tu próxima descarga ZIP.</p>
      <p class="field-hint">OCSP/CRL, capturas y sellos: lectura de archivos locales en Historial; no se obtienen automáticamente.</p></fieldset>
      <div class="submit-row"><p class="field-hint" data-form-message role="status">El resultado se guarda en el historial. No se inicia sesión ni se transfieren archivos.</p><button type="submit" class="primary" {"disabled" if not services else ""}>Inspeccionar servicio</button></div></form>
      <div class="quiet-note"><span>{total} registros locales</span><a href="#inventario">{len(inventory)} entradas pasivas · {pending} pendientes de evidencia</a></div>'''
    import_panel = f'''<div class="section-heading"><div><p class="eyebrow">SIN TRÁFICO DE RED</p><h2>Inventario pasivo</h2><p>Registra lo aportado por una fuente. Una URL no demuestra una conexión TLS.</p></div><span class="badge pending">{pending} pendientes</span></div>
      <div class="forms"><form method="post" action="/import" class="card">{csrf}<h3>Importar JSON local</h3><label for="local-file">Archivo de inventario</label><input id="local-file" type="file" accept=".json,application/json"><label for="document">Contenido del archivo</label><textarea id="document" name="document" rows="8" required maxlength="1900000" spellcheck="false" placeholder='{{"records": [...]}}'></textarea><p id="file-message" class="field-hint" role="status">Leer el archivo no lo guarda; pulsa Importar para incorporarlo.</p><button type="submit">Importar sin conexión</button></form>
      <form method="post" action="/add" class="card">{csrf}<h3>Captura manual</h3><label>Nombre<input name="name" required maxlength="255"></label><label>URL observada<input name="url" required maxlength="2048" placeholder="https://example.invalid/"></label><div class="pair"><label>IP aportada<input name="ip" required maxlength="45"></label><label>Puerto<input type="number" name="port" min="1" max="65535" required></label></div>
      <label>Protocolo<select name="protocol">{''.join(f'<option value="{p}">{p.upper()}</option>' for p in ('http','https','ssh','ftp','ftps','smtp','imap'))}</select></label><label>Fecha de observación con zona<input name="observed_at" required placeholder="2026-12-05T15:00:00Z"></label><div class="pair"><label>Fuente<select name="source_kind"><option value="synthetic">Sintética</option><option value="manual">Manual</option><option value="shodan">Shodan, copia manual</option></select></label><label>Descripción de la fuente<input name="source_label" required maxlength="500"></label></div><label>Banner aportado<textarea name="banner" rows="2" maxlength="2000"></textarea></label><button type="submit">Guardar observación</button></form></div>
      <h3 class="list-heading">Entradas recientes</h3>{render_records(inventory)}'''
    history_panel = f'''<div class="section-heading"><div><p class="eyebrow">EVIDENCIA CONSERVADA</p><h2>Historial local</h2><p>Hasta 200 registros recientes; las exportaciones incluyen todo el historial.</p></div><div class="actions"><a class="button secondary" href="/export.json">Exportar JSON</a><a class="button secondary" href="/export.csv">Exportar CSV</a></div></div>
      <details class="card export-panel" open><summary>Descargar evidencia de una sesión</summary><form method="post" action="/bundle" data-requires-evidence>{csrf}<label>Sesión<select name="report_id" required>{session_options}</select></label><div class="evidence-grid">{choices}</div><div class="submit-row"><p class="field-hint" data-form-message role="status">El manifiesto comprueba integridad; no acredita origen ni sello temporal.</p><button type="submit">Descargar ZIP</button></div></form></details>
      <details class="card"><summary>Verificar un paquete o leer evidencia adicional</summary><div class="forms"><form method="post" action="/verify-zip" data-binary-form>{csrf}<h3>Comprobar integridad de un ZIP</h3><label>Archivo<input type="file" data-binary-input accept=".zip" required></label><input type="hidden" name="data"><button type="submit">Verificar paquete</button></form>
      <form method="post" action="/evidence-file" data-binary-form>{csrf}<h3>Leer archivo de evidencia</h3><label>Formato<select name="kind"><option value="dnssec">DNSSEC · registros de seguridad DNS</option><option value="ocsp">OCSP · estado de certificados</option><option value="crl">CRL · lista de revocación</option><option value="pcap">PCAP · captura proporcionada</option><option value="timestamp">RFC 3161 · sello temporal</option></select></label><label>Archivo<input type="file" data-binary-input required></label><input type="hidden" name="data"><input type="hidden" name="filename"><p class="field-hint">Lectura de estructura. Firma, cadena, revocación y sello no se verifican criptográficamente.</p><button type="submit">Leer sin consultas externas</button></form></div></details>{render_records(records)}'''
    compare_panel = f'''<div class="section-heading"><div><p class="eyebrow">COMPARAR EVIDENCIA</p><h2>Qué cambió entre dos registros</h2><p>Se muestran cambios y ausencias con su fuente. Comparar no vuelve a conectar al destino.</p></div></div>
      <form method="post" action="/compare" class="card">{csrf}<div class="pair"><label>Antes<select name="before" required>{session_options}</select></label><label>Después<select name="after" required>{session_options}</select></label></div><button type="submit">Comparar registros</button></form>
      <details class="card"><summary>Escenario de Mosca · supuestos de migración</summary><form method="post" action="/mosca">{csrf}<div class="triple"><label>X · Años de confidencialidad<input name="x" type="number" min="0" max="1000" step="any" required></label><label>Y · Años para migrar<input name="y" type="number" min="0" max="1000" step="any" required></label><label>Z · Horizonte hipotético<input name="z" type="number" min="0" max="1000" step="any" required></label></div><p class="field-hint">Escenario con datos aportados por el usuario; no predice computadores cuánticos.</p><button type="submit">Calcular X + Y &gt; Z</button></form></details>'''
    protocols = {'http': 'Respuesta y Location, sin seguir redirecciones.', 'https': 'TLS y certificado; confianza y nombre separados.', 'ssh': 'Banner y clave de host antes de autenticar.', 'ftp': 'Solo saludo, sin inicio de sesión.', 'ftps': 'AUTH TLS en el control; datos no observados.', 'smtp': 'STARTTLS, sin envío de correo.', 'imap': 'STARTTLS, sin autenticación de usuario.'}
    lab_cards = []
    for protocol, description in protocols.items():
        permitted = [(key, value) for key, value in services.items() if value['protocol'] == protocol]
        actions = []
        for key, value in permitted:
            if key in ('http-local','https-local','ssh-local','ftp-local','ftps-local','smtp-local','imap-local') and value['ip'] == '127.0.0.1':
                actions.append(f'<form method="post" action="/lab-start">{csrf}<input type="hidden" name="service_id" value="{esc(key)}"><button type="submit" class="secondary">Iniciar {esc(key)}</button></form>')
        lab_cards.append(f'<article class="card protocol-card"><h3>{protocol.upper()}</h3><p class="field-hint">{esc(GLOSSARY[protocol.upper()])}</p><p>{description}</p>{"".join(actions) or "<p class=\"field-hint\">Sin laboratorio gestionado configurado.</p>"}</article>')
    owned = list(runtime.labs) if runtime else []
    lab_panel = f'''<div class="section-heading"><div><p class="eyebrow">SERVICIOS DE PRÁCTICA</p><h2>Laboratorio</h2><p>Inicia un servicio permitido por vez y luego selecciónalo en Inspeccionar.</p></div><span class="badge">{len(owned)} activos de esta instancia</span></div><div class="cards">{''.join(lab_cards)}</div>
      <form method="post" action="/lab-stop" class="stop-labs">{csrf}<button type="submit" class="secondary">Detener laboratorios de esta instancia</button></form>
      <p class="field-hint">Se gestionan solo los servicios creados por este panel. Las claves de práctica se conservan aparte de los informes.</p>
      <details class="card" id="pqc"><summary>PQC · demostraciones sintéticas</summary><p>Los siguientes perfiles son datos inventados. No levantan un servidor ni prueban una negociación real.</p><div class="forms"><form method="post" action="/scenario">{csrf}<label>Perfil<select name="profile"><option value="clasico">Clásico · X25519 y RSA</option><option value="hibrido">Híbrido · X25519MLKEM768 y RSA</option><option value="pqc">PQC · MLKEM1024 y mldsa87</option></select></label><button type="submit">Guardar escenario sintético</button></form>
      <form method="post" action="/pqc-import">{csrf}<label>Evidencia JSON con identificadores y mensajes<textarea name="document" rows="5" required placeholder="Contenido según pqc-evidence.schema.json"></textarea></label><button type="submit">Interpretar evidencia de la fuente</button></form></div></details>'''
    service_rows = ''.join(f'<tr><td>{esc(key)}</td><td>{esc(endpoint(value))}</td><td>{esc(value.get("expected_name", "No aplica"))}</td></tr>' for key, value in services.items())
    config_panel = f'''<div class="section-heading"><div><p class="eyebrow">PERMISOS Y PREFERENCIAS</p><h2>Configuración</h2><p>Los destinos activos vienen de la configuración local y no se amplían desde una URL importada.</p></div></div>
      <div class="card"><h3>Servicios permitidos</h3><div class="table-scroll"><table><thead><tr><th>Identificador</th><th>Destino</th><th>Nombre esperado TLS</th></tr></thead><tbody>{service_rows}</tbody></table></div><p class="field-hint">Después de modificar el archivo de configuración, reinicia el panel para aplicar los permisos.</p></div>
      <form method="post" action="/preferences" class="card" data-requires-evidence>{csrf}<h3>Exportación preferida</h3><div class="evidence-grid">{choices}</div><div class="submit-row"><p class="field-hint" data-form-message role="status">La elección se utiliza al descargar evidencia; el historial conserva los datos originales.</p><button type="submit">Guardar preferencias</button></div></form><a class="text-link" href="/guides">Consultar guías de migración por plataforma</a>'''
    glossary = ''.join(f'<dt>{esc(short)}</dt><dd>{esc(long)}</dd>' for short, long in GLOSSARY.items())
    about_panel = f'''<div class="intro card"><div><p class="eyebrow">EDICIÓN EDUCATIVA</p><h2>Acerca de TLS Inspector {__version__}</h2><p>Inventario criptográfico local con procedencia explícita y evidencia verificable de integridad.</p></div><span class="version">v{__version__}</span></div>
      <div class="card"><h3>Cómo se obtienen los resultados</h3><p>La importación pasiva conserva datos de la fuente. La inspección activa hace una conexión normal al servicio loopback elegido. Certificado, firma del emisor, grupo de intercambio y firma del saludo son campos distintos.</p><p>«No observado» significa falta de evidencia. No se emiten notas ni certificaciones; una sesión no enumera todas las capacidades del servidor.</p><div class="actions"><a class="button secondary" href="/about.json">Descargar diagnóstico</a><a class="button secondary" href="/export.cbom.json">Descargar CBOM CycloneDX 1.6</a></div></div>
      <details class="card"><summary>Diagnóstico de esta instancia</summary><pre>{esc(json.dumps(diagnostics(runtime), ensure_ascii=False, indent=2))}</pre></details><details class="card"><summary>Glosario de siglas y referencias</summary><dl>{glossary}</dl><p>Referencias: RFC 8446, IANA TLS Parameters, FIPS 203/204, RFC 10042 y RFC 3161. En README y ESTADO_IMPLEMENTACION.md se documentan sus enlaces, métodos y límites.</p></details>'''
    panels = {'inspeccionar': inspect_panel, 'inventario': import_panel, 'historial': history_panel, 'comparar': compare_panel, 'laboratorio': lab_panel, 'configuracion': config_panel, 'acerca': about_panel}
    content = ''.join(f'<section id="{key}" class="workspace-panel" data-panel role="tabpanel" aria-labelledby="tab-{key}">{panels[key]}</section>' for key, _ in tabs)
    shield = '<svg viewBox="0 0 32 38" fill="none" aria-hidden="true"><path d="M16 2 29 7v11c0 8-7 14-13 18C10 32 3 26 3 18V7L16 2Z" stroke="currentColor" stroke-width="2"/><path d="m10 18 4 4 8-9" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>'
    return f'''<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>TLS Inspector {__version__} · Laboratorio</title><link rel="stylesheet" href="/style.css"><script src="/app.js" defer></script></head>
      <body><a class="skip-link" href="#contenido">Ir al contenido</a><header class="app-header"><div class="brand">{shield}<div><h1>TLS Inspector</h1><p>Inventario criptográfico · preparación PQC · evidencia local</p></div></div><div class="header-actions"><span class="version">v{__version__}</span><span class="local">Solo local</span><form method="post" action="/shutdown">{csrf}<button type="submit" class="danger compact">Cerrar TLS Inspector</button></form></div></header>
      <nav class="app-tabs" role="tablist" aria-label="Secciones de TLS Inspector">{navigation}</nav><main id="contenido" tabindex="-1">{content}<noscript><p class="quiet-note">Las secciones se muestran completas porque JavaScript está desactivado. Las acciones de formulario siguen disponibles; leer archivos binarios requiere JavaScript.</p></noscript></main>
      <footer><span>TLS Inspector {__version__} · Edición educativa</span><span>Hora UTC del reloj local · sin sello validado</span></footer></body></html>'''
