"use strict";
// Navegación por tareas con enlaces funcionales si JavaScript no está disponible.
const tabs = [...document.querySelectorAll('.tab-link[role="tab"]')];
const panels = [...document.querySelectorAll("[data-panel]")];
if (tabs.length && panels.length) {
  const aliases = {evidencias: "historial", pqc: "laboratorio", "laboratorios-gestionados": "laboratorio"};
  const activate = () => {
    const hash = location.hash.slice(1);
    if (hash === "contenido") return;
    const requested = aliases[hash] || hash || "inspeccionar";
    const selected = panels.some(panel => panel.id === requested) ? requested : "inspeccionar";
    for (const panel of panels) panel.hidden = panel.id !== selected;
    for (const tab of tabs) {
      const active = tab.getAttribute("aria-controls") === selected;
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
    }
    document.body.classList.add("tabs-ready");
    if (hash === "pqc") document.getElementById("pqc").open = true;
  };
  window.addEventListener("hashchange", activate);
  window.addEventListener("popstate", activate);
  activate();
  for (const tab of tabs) tab.addEventListener("click", event => {
    if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const destination = tab.getAttribute("href");
    if (location.hash !== destination) history.pushState(null, "", destination);
    activate();
  });
  tabs.forEach((tab, index) => tab.addEventListener("keydown", event => {
    let next;
    if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
    if (event.key === "ArrowLeft") next = (index + tabs.length - 1) % tabs.length;
    if (event.key === "Home") next = 0;
    if (event.key === "End") next = tabs.length - 1;
    if (next !== undefined) {
      event.preventDefault();
      tabs[next].focus();
      tabs[next].click();
    }
  }));
}
const servicePicker = document.getElementById("scan-service");
if (servicePicker) {
  const showTarget = () => {
    const option = servicePicker.selectedOptions[0];
    const values = option ? option.dataset : {};
    for (const [id, value] of Object.entries({"scan-target": values.url, "scan-protocol": values.protocol, "scan-port": values.port, "scan-sni": values.sni})) {
      document.getElementById(id).value = value || "";
    }
  };
  servicePicker.addEventListener("change", showTarget);
  showTarget();
}
document.querySelectorAll("[data-requires-evidence]").forEach(form => {
  form.addEventListener("submit", event => {
    if (!form.querySelector("[data-evidence-choice]:checked")) {
      event.preventDefault();
      form.querySelector("[data-form-message]").textContent = "Selecciona al menos una categoría para la descarga.";
      form.querySelector("[data-evidence-choice]").focus();
      return;
    }
    if (form.getAttribute("action") === "/inspect") {
      const button = form.querySelector('button[type="submit"]');
      button.disabled = true;
      button.textContent = "Inspeccionando…";
    }
  });
});
const picker = document.getElementById("local-file");
if (picker) picker.addEventListener("change", async () => {
  const file = picker.files[0];
  const message = document.getElementById("file-message");
  if (!file) return;
  if (file.size > 1900000) {
    message.textContent = "El archivo supera el límite de 1,9 MB.";
    return;
  }
  try {
    document.getElementById("document").value = await file.text();
    message.textContent = "Archivo leído localmente. Pulsa Importar sin conexión para guardarlo.";
  } catch {
    message.textContent = "No se pudo leer el archivo.";
  }
});

document.querySelectorAll("[data-binary-form]").forEach(form => {
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const file = form.querySelector("[data-binary-input]").files[0];
    if (!file || file.size > 10000000) { alert("Selecciona un archivo de hasta 10 MB."); return; }
    const button = form.querySelector("button");
    button.disabled = true;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      let binary = "";
      for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
      form.elements.data.value = btoa(binary);
      if (form.elements.filename) form.elements.filename.value = file.name;
      form.submit();
    } catch { button.disabled = false; alert("No se pudo leer el archivo."); }
  });
});
const shutdown = document.querySelector('form[action="/shutdown"]');
if (shutdown) shutdown.addEventListener("submit", async event => {
  event.preventDefault();
  const button = shutdown.querySelector("button");
  button.disabled = true;
  try {
    const response = await fetch("/shutdown", {method: "POST", body: new URLSearchParams(new FormData(shutdown)), cache: "no-store"});
    if (!response.ok) throw new Error("Cierre rechazado");
    const heading = document.createElement("h1");
    heading.textContent = "Cierre solicitado";
    const state = document.createElement("p");
    state.textContent = "Esperando a que el panel deje de responder…";
    document.body.replaceChildren(heading, state);
    const deadline = Date.now() + 15000;
    const check = async () => {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), 1000);
      try {
        await fetch("/health", {cache: "no-store", signal: controller.signal});
        if (Date.now() < deadline) setTimeout(check, 500);
        else state.textContent = "El panel todavía responde. Revisa el proceso antes de dar el cierre por confirmado.";
      } catch { state.textContent = "Este panel ya no responde. Puedes cerrar esta pestaña; el historial se conserva."; }
      finally { clearTimeout(timeout); }
    };
    setTimeout(check, 400);
  } catch { button.disabled = false; alert("No se pudo solicitar el cierre."); }
});
