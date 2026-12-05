"""Secciones del panel sin duplicar motor ni datos."""
import html
import json

from . import __version__
from .about import GLOSSARY, diagnostics
from .bundles import CATEGORIES


def esc(value):
    return html.escape(str(value), quote=True)


def enhance_page(page, history, token, services, runtime=None):
    csrf = f'<input type="hidden" name="csrf" value="{esc(token)}">'
    records = history.list(limit=200)
    options = ''.join(f'<option value="{r["id"]}">{esc(r["target"].get("name") or r["target"].get("url") or r["target"].get("ip") or r["target"].get("file"))} · {esc(r["status"])} · {esc(r["id"][:8])}</option>' for r in records)
    selected = history.preference()
    labels = {"json": "JSON (datos estructurados)", "csv": "CSV (valores separados por comas)",
              "html": "HTML (informe web)", "certificate": "Certificado público conservado", "cbom": "CBOM (lista de materiales criptográficos)"}
    checks = ''.join(f'<label class="check"><input type="checkbox" name="category_{name}" value="1" {"checked" if name in selected else ""}>{labels[name]}</label>' for name in CATEGORIES)
    tools = f'''<section id="evidencias"><h2>Evidencia y comparación</h2><div class="forms">
      <form method="post" action="/bundle" class="card">{csrf}<h3>Descargar evidencia ZIP</h3>
      <label>Sesión<select name="report_id" required>{options}</select></label>{checks}
      <p>Se recuerda la selección. Ausencias declaradas; sin claves privadas. El manifiesto comprueba integridad, no autenticidad ni tiempo.</p>
      <button type="submit">Descargar ZIP de esta sesión</button></form>
      <form method="post" action="/compare" class="card">{csrf}<h3>Comparar registros</h3>
      <label>Antes<select name="before" required>{options}</select></label>
      <label>Después<select name="after" required>{options}</select></label><button type="submit">Ver cambios sin conectar</button></form></div>
      <div class="forms"><form method="post" action="/verify-zip" class="card" data-binary-form>{csrf}<h3>Verificar un ZIP local</h3>
      <label>Paquete<input type="file" data-binary-input accept=".zip" required></label><input type="hidden" name="data"><button type="submit">Comprobar integridad</button></form>
      <form method="post" action="/evidence-file" class="card" data-binary-form>{csrf}<h3>Leer evidencia local</h3>
      <label>Formato<select name="kind"><option value="dnssec">DNSSEC (registros de seguridad DNS)</option><option value="ocsp">OCSP (estado de certificados)</option><option value="crl">CRL (lista de revocación)</option><option value="pcap">PCAP (archivo de captura)</option><option value="timestamp">RFC 3161 (sello temporal)</option></select></label>
      <label>Archivo<input type="file" data-binary-input required></label><input type="hidden" name="data"><input type="hidden" name="filename">
      <p>Solo lectura de estructura. Firma, cadena, vigencia y sello no se verifican. PCAP se resume sin capturar ni descifrar tráfico.</p>
      <button type="submit">Leer archivo sin consultas externas</button></form></div></section>
      <section id="pqc"><h2>PQC (criptografía poscuántica): evidencia y escenarios</h2>
      <p>Intercambio y autenticación se interpretan por separado. Los perfiles siguientes son datos inventados: no levantan un servidor ni negocian una conexión.</p>
      <div class="forms"><form method="post" action="/scenario" class="card">{csrf}<h3>Perfil sintético</h3>
      <label>Perfil<select name="profile"><option value="clasico">Clásico: X25519 y certificado RSA</option><option value="hibrido">Híbrido: X25519MLKEM768 y certificado RSA</option><option value="pqc">PQC: MLKEM1024 y firma mldsa87</option></select></label><button type="submit">Guardar escenario sintético</button></form>
      <form method="post" action="/pqc-import" class="card">{csrf}<h3>Importar evidencia estructurada</h3><label>JSON según pqc-evidence.schema.json<textarea name="document" rows="7" required></textarea></label><button type="submit">Interpretar evidencia de la fuente</button></form></div>
      <form method="post" action="/mosca" class="card">{csrf}<h3>Escenario de Mosca</h3><div class="pair"><label>X: años de confidencialidad<input type="number" name="x" min="0" max="1000" step="any" required></label><label>Y: años para migrar<input type="number" name="y" min="0" max="1000" step="any" required></label><label>Z: horizonte hipotético en años<input type="number" name="z" min="0" max="1000" step="any" required></label></div><p>Supuestos del usuario, sin predicción cuántica ni puntuación del servicio.</p><button type="submit">Calcular escenario</button></form></section>'''
    lab_actions = ''.join(f'<form method="post" action="/lab-start">{csrf}<input type="hidden" name="service_id" value="{esc(key)}"><button type="submit">Iniciar laboratorio {esc(key)}</button></form>' for key, value in services.items() if value["ip"] == "127.0.0.1" and key in ("http-local", "https-local", "ssh-local", "ftp-local", "ftps-local", "smtp-local", "imap-local"))
    labs = f'''<section id="laboratorios-gestionados"><h2>Laboratorios de esta instancia</h2><p>Inicia un servicio educativo permitido por vez. La PKI de práctica se genera aparte y sus claves quedan fuera de la evidencia.</p><div class="cards">{lab_actions}</div>
      <form method="post" action="/lab-stop">{csrf}<button type="submit">Detener laboratorios de esta instancia</button></form><p>Los servicios que hayas iniciado en otras terminales no son gestionados por este panel.</p></section>'''
    glossary = ''.join(f'<dt>{esc(short)}</dt><dd>{esc(long)}</dd>' for short, long in GLOSSARY.items())
    about = f'''<section id="acerca"><h2>Acerca de TLS Inspector {__version__}</h2>
      <p>Inventario educativo defensivo. Importar datos no consulta sus URL. Una sesión local no enumera todas las capacidades de un servidor. Sin certificación ni calificación A–F.</p>
      <p>Datos importados, sintéticos, negociados y verificados conservan su procedencia. Certificado, firma del emisor, grupo de intercambio y firma del saludo son evidencias distintas.</p>
      <p><a href="/about.json">Descargar diagnóstico</a> · <a href="/export.cbom.json">Descargar CBOM CycloneDX 1.6</a> · <a href="/guides">Guías de migración</a></p>
      <details><summary>Diagnóstico de esta instancia</summary><pre>{esc(json.dumps(diagnostics(runtime), ensure_ascii=False, indent=2))}</pre></details>
      <details><summary>Glosario de siglas y fuentes</summary><dl>{glossary}</dl><p>Referencias documentadas: RFC 8446, IANA TLS Parameters, FIPS 203/204, RFC 10042 y RFC 3161. Consulta README y ESTADO_IMPLEMENTACION.md para métodos, enlaces y validación por plataforma.</p></details>
      <form method="post" action="/shutdown">{csrf}<button class="danger" type="submit">Cerrar TLS Inspector</button></form>
      <p>Detiene este panel, inspecciones y laboratorios que creó esta instancia. Conserva el historial. No detiene programas externos.</p></section>'''
    navigation = '<a href="#evidencias">Evidencias</a><a href="#pqc">PQC</a><a href="#acerca">Acerca de y cierre</a>'
    page = page.replace('</nav>', navigation + '</nav>')
    page = page.replace('</main>', labs + tools + about + '</main>')
    page = page.replace('PQC y ampliaciones: etapa 3 pendiente.', 'Lectores locales disponibles; validación criptográfica avanzada y plataformas nativas pendientes.')
    return page
