#!/usr/bin/env sh
set -eu

project_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
venv_path="$project_root/.venv"
venv_python="$venv_path/bin/python"
recreate=${1:-}

compatible() {
    [ -x "$1" ] && "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)'
}

if [ -e "$venv_path" ] && ! compatible "$venv_python"; then
    if [ "$recreate" != "--recreate" ]; then
        echo 'O .venv está corrompido ou usa Python anterior ao 3.11.' >&2
        echo 'Execute novamente com: ./setup.sh --recreate' >&2
        exit 1
    fi
    case "$venv_path" in
        "$project_root/.venv") rm -rf -- "$venv_path" ;;
        *) echo "Recusa de segurança: destino inesperado: $venv_path" >&2; exit 1 ;;
    esac
fi

if [ ! -x "$venv_python" ]; then
    python_cmd=${PYTHON:-python3}
    command -v "$python_cmd" >/dev/null 2>&1 || { echo 'python3 não encontrado.' >&2; exit 1; }
    compatible "$(command -v "$python_cmd")" || { echo 'Python 3.11 ou superior é obrigatório.' >&2; exit 1; }
    "$python_cmd" -m venv "$venv_path"
fi

compatible "$venv_python" || { echo 'Falha ao criar ambiente compatível.' >&2; exit 1; }
"$venv_python" -m pip install --disable-pip-version-check -r "$project_root/requirements-lock.txt"
"$venv_python" -m pip check
"$venv_python" -c "import flask, requests, dnslib, scapy, tabulate; print('Ambiente pronto:', __import__('sys').executable)"
