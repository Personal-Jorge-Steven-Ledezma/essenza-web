"""Guías de revisión manual, sin inferir plataforma de banners ni cambiar equipos."""
from html import escape

GUIDES = {
    "nginx": {"source": "https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve",
              "checks": ["Confirmar versión de nginx y biblioteca TLS con nginx -V.",
                         "Consultar los grupos que soporta esa compilación; no basta con la versión de Python del inspector.",
                         "En un nginx de laboratorio con soporte confirmado: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
                         "Guardar copia de configuración; ejecutar nginx -t antes de recargar manualmente.",
                         "Verificar una conexión normal con evidencia del grupo final. Si no está disponible, declarar no observado.",
                         "Reversión: restaurar la copia, nginx -t y recarga manual. No ejecutar desde este panel."]},
    "openssh": {"source": "https://man.openbsd.org/sshd_config#KexAlgorithms",
                "checks": ["Confirmar versión instalada y salida local de ssh -Q kex.",
                           "Solo si esa compilación incluye el identificador: KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
                           "Guardar copia; validar con sshd -t. Mantener una sesión administrativa aparte al cambiar un servidor propio.",
                           "El adaptador actual registra la clave de host pero no expone el intercambio final: no usar esa clave como prueba de migración.",
                           "Reversión: restaurar configuración y validar antes de la recarga manual."]},
}


def guide_page():
    cards = []
    for name, guide in GUIDES.items():
        cards.append('<section class="card"><h2>' + escape(name) + '</h2><ol>' + ''.join('<li>' + escape(c) + '</li>' for c in guide['checks']) + '</ol><a href="' + escape(guide['source'], quote=True) + '">Documentación oficial (abrir manualmente)</a></section>')
    return '''<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Guías de migración</title><link rel="stylesheet" href="/style.css"></head><body><main class="result-page"><p class="eyebrow">TLS INSPECTOR · REVISIÓN MANUAL</p><h1>Guías de migración</h1><p>Plantillas condicionadas a versión y backend. No son cambios aplicados ni configuraciones certificadas. El inventario importado no identifica por sí solo una plataforma.</p>''' + ''.join(cards) + '<p>Apache, IIS, HAProxy, Caddy, Postfix, Dovecot, MikroTik, Cisco y Fortinet: configuración exacta pendiente de verificar contra producto y versión reales. No se genera una receta inventada a partir del banner.</p><p>El perfil CNSA no se certifica por un nombre de grupo. Los plazos de migración necesitan una referencia y versión de política aplicables al contexto.</p><a class="button secondary" href="/#configuracion">Volver a Configuración</a></main></body></html>'
