#!/usr/bin/env bash
# Installs Network-Call from source for the current user (Kali / Debian / Ubuntu).
# Nothing is installed system-wide and no root rights are needed.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${HOME}/.local/share/network-call"
BIN="${HOME}/.local/bin"

command -v python3 >/dev/null || { echo "python3 is required"; exit 1; }

python3 -m venv "${TARGET}/venv"
"${TARGET}/venv/bin/pip" install --quiet --upgrade pip
"${TARGET}/venv/bin/pip" install --quiet -r "${HERE}/requirements.txt"

mkdir -p "${TARGET}/app" "${BIN}"
cp -r "${HERE}"/*.py "${TARGET}/app/"

cat > "${BIN}/network-call" <<LAUNCHER
#!/usr/bin/env bash
exec "${TARGET}/venv/bin/python" "${TARGET}/app/main.py" "\$@"
LAUNCHER
chmod +x "${BIN}/network-call"

echo "Installed. Run:  network-call capture.pcap"
echo "(make sure ${BIN} is in your PATH)"
echo "Remove with:  rm -rf '${TARGET}' '${BIN}/network-call'"
