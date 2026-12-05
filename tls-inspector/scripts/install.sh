#!/bin/sh
set -eu
tls_script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if command -v python3.12 >/dev/null 2>&1; then
  exec python3.12 "$tls_script_dir/install.py" "$@"
fi
exec python3 "$tls_script_dir/install.py" "$@"
