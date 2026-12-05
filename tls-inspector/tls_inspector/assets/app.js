"use strict";
const picker = document.getElementById("local-file");
picker.addEventListener("change", async () => {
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
