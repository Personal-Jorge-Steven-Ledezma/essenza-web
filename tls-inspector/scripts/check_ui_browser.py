import json
from pathlib import Path
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parents[1]
output = root / 'reports' / 'ui-reference'
output.mkdir(parents=True, exist_ok=True)
errors, blocked = [], []
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True, args=['--disable-background-networking'])
    context = browser.new_context(viewport={'width': 1440, 'height': 1080}, device_scale_factor=1)
    def guard(route):
        url = urlsplit(route.request.url)
        if url.scheme in ('http', 'https') and url.hostname == '127.0.0.1' and url.port == 8766:
            route.continue_()
        else:
            blocked.append(route.request.url)
            route.abort()
    context.route('**/*', guard)
    page = context.new_page()
    page.on('pageerror', lambda err: errors.append(str(err)))
    page.on('console', lambda msg: errors.append(msg.text) if msg.type == 'error' else None)
    response = page.goto('http://127.0.0.1:8766/', wait_until='networkidle')
    assert response.status == 200
    observed_version = page.title().split('TLS Inspector ', 1)[1].split(' ·', 1)[0]
    assert page.locator('[data-panel]:visible').count() == 1
    page.locator('#inspeccionar').wait_for(state='visible')
    assert page.get_by_role('tab').count() == 7
    page.locator('#scan-service').select_option('http-local')
    assert page.locator('#scan-target').input_value().startswith('http://127.0.0.1:8080')
    assert page.locator('#scan-protocol').input_value() == 'HTTP'
    page.locator('#scan-service').select_option('https-local')
    page.screenshot(path=str(output/'desktop.png'), full_page=True)
    for name, panel in [('Inventario pasivo','inventario'),('Historial','historial'),('Comparar','comparar'),('Laboratorio','laboratorio'),('Configuración','configuracion'),('Acerca de','acerca')]:
        page.get_by_role('tab',name=name,exact=True).click()
        page.locator('#'+panel).wait_for(state='visible')
        assert page.locator('[data-panel]:visible').count() == 1
    page.get_by_role('tab',name='Inventario pasivo',exact=True).focus()
    page.keyboard.press('Home')
    page.locator('#inspeccionar').wait_for(state='visible')
    page.keyboard.press('ArrowRight')
    page.locator('#inventario').wait_for(state='visible')
    page.goto('http://127.0.0.1:8766/#configuracion',wait_until='networkidle')
    page.locator('#configuracion').wait_for(state='visible')
    page.goto('http://127.0.0.1:8766/',wait_until='networkidle')
    page.set_viewport_size({'width':390,'height':844})
    assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
    page.screenshot(path=str(output/'mobile.png'),full_page=True)
    for tab in page.get_by_role('tab').all():
        tab.click()
        assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
    assert not blocked, blocked
    assert not errors, errors
    browser.close()
summary={'version':observed_version,'browser':'Chromium headless 158 / Playwright 1.65.0','desktop_viewport':[1440,1080],
         'mobile_viewport':[390,844],'tabs':7,'keyboard_navigation':'passed','single_visible_panel':'passed',
         'target_selection':'passed; no inspection submitted','hash_navigation':'passed','horizontal_overflow':'absent',
         'browser_errors':errors,'external_requests':blocked,'screenshots':'reports/ui-reference/desktop.png and mobile.png',
         'scope':'Read-only browser QA; no target connections, history or preferences modified.'}
(root/'evidence/ui-reference-browser.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps(summary,ensure_ascii=False,indent=2))
