"""Instalación por usuario con actualización conservadora y datos separados."""
import argparse
import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import venv
from contextlib import closing
from pathlib import Path


def default_prefix():
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "TLSInspector"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "TLSInspector"
    return Path(os.environ.get("XDG_DATA_HOME", str(Path.home() / ".local" / "share"))) / "tls-inspector"


def prepare(prefix, source):
    prefix, source = Path(prefix).resolve(), Path(source).resolve()
    if prefix == source or source in prefix.parents:
        raise ValueError("Elige un destino de instalación fuera del código fuente.")
    marker = prefix / ".tls-inspector-install.json"
    if prefix.exists() and any(prefix.iterdir()) and not marker.exists():
        raise ValueError("El destino contiene archivos ajenos a una instalación de TLS Inspector.")
    prefix.mkdir(parents=True, exist_ok=True)
    app, data = prefix / "app", prefix / "data"
    data.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=prefix, prefix="stage-") as temporary:
        stage = Path(temporary) / "app"
        shutil.copytree(source, stage, ignore=shutil.ignore_patterns(".venv", "reports", "lab", "__pycache__", ".git", "*.key", "*.sqlite3", ".DS_Store"))
        backup = prefix / "previous-app"
        if backup.exists():
            shutil.rmtree(backup)
        if app.exists():
            app.rename(backup)
        try:
            stage.rename(app)
        except BaseException:
            if backup.exists():
                backup.rename(app)
            raise
    old_db, new_db = source / "reports" / "history.sqlite3", data / "history.sqlite3"
    if old_db.exists() and not new_db.exists():
        with closing(sqlite3.connect(old_db)) as original, closing(sqlite3.connect(new_db)) as migrated, migrated:
            original.backup(migrated)
        sessions = old_db.parent / "sessions"
        if sessions.exists():
            shutil.copytree(sessions, data / "sessions", dirs_exist_ok=True)
    marker.write_text(json.dumps({"application": "TLS Inspector", "data_location": "data/"}) + "\n", encoding="utf-8")
    return app, data


def main():
    parser = argparse.ArgumentParser(description="Instalar TLS Inspector sin permisos de administrador; requiere Python 3.12+")
    parser.add_argument("--prefix", type=Path, default=default_prefix())
    parser.add_argument("--prepare-only", action="store_true", help="Comprobar copia y migración; no instalar dependencias ni accesos")
    args = parser.parse_args()
    if sys.version_info < (3, 12):
        raise SystemExit("Se requiere Python 3.12 o posterior; consulta README.")
    source = Path(__file__).resolve().parents[1]
    app, data = prepare(args.prefix, source)
    prefix = app.parent
    if args.prepare_only:
        print("Archivos preparados y datos conservados; dependencias/lanzadores no instalados.")
        return
    env = prefix / "venv"
    venv.EnvBuilder(with_pip=True).create(env)
    python = env / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    subprocess.run([str(python), "-m", "pip", "install", "--only-binary=:all:", "-r", str(app / "requirements.txt")], check=True)
    subprocess.run([str(python), "-m", "pip", "check"], check=True)
    launcher = prefix / "launch.py"
    launcher.write_text('import os, subprocess, sys\nfrom pathlib import Path\nroot=Path(__file__).resolve().parent\napp=root/"app"\nraise SystemExit(subprocess.call([sys.executable,"-m","tls_inspector","--db",str(root/"data"/"history.sqlite3"),"panel","--config",str(app/"examples"/"config.json"),"--host","127.0.0.1","--port","8766"],cwd=app))\n', encoding="utf-8")
    if os.name == "nt":
        batch = prefix / "TLS Inspector.cmd"
        batch.write_text(f'@echo off\r\n"{python}" "{launcher}"\r\npause\r\n', encoding="utf-8")
        # Pasar rutas como datos del entorno, nunca interpolarlas como código PowerShell.
        ps = '$w=New-Object -ComObject WScript.Shell; foreach($folder in @([Environment]::GetFolderPath("Desktop"),[Environment]::GetFolderPath("Programs"))) {$s=$w.CreateShortcut((Join-Path $folder "TLS Inspector.lnk")); $s.TargetPath=$env:TLS_INSPECTOR_LAUNCH; $s.Save()}'
        subprocess.run(["powershell.exe", "-NoProfile", "-Command", ps], env=dict(os.environ, TLS_INSPECTOR_LAUNCH=str(batch)), check=True)
    else:
        import shlex
        command = prefix / "TLS Inspector.command"
        command.write_text("#!/bin/sh\nexec " + shlex.quote(str(python)) + " " + shlex.quote(str(launcher)) + "\n", encoding="utf-8")
        command.chmod(0o700)
    print("Instalación preparada. Ejecuta el lanzador TLS Inspector y abre http://127.0.0.1:8766/.")
    print("Se conserva data/; previous-app/ permite recuperar el código anterior. Instalador nativo firmado pendiente.")


if __name__ == "__main__":
    main()
