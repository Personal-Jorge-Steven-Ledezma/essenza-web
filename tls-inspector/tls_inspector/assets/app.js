"use strict";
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
