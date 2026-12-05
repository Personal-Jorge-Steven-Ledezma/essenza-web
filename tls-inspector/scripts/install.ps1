$ErrorActionPreference = "Stop"
py -3.12 (Join-Path $PSScriptRoot "install.py") @args
if ($LASTEXITCODE -ne 0) { throw "No se completó la instalación. Revisa Python 3.12 y los mensajes anteriores." }
