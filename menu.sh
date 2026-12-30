#!/usr/bin/env bash
set -eu
cd -- "$(dirname -- "$0")"
(( EUID != 0 )) || exit 1
entry="${XDG_DATA_HOME:-$HOME/.local/share}/applications/local.wiretap.Ask.Preview.desktop"
if [[ ${1:-} == remove ]]; then
    rm -f -- "$entry"
    exit
fi
[[ "$PWD" =~ ^[a-zA-Z0-9._/\ -]+$ ]] || { echo "Use a simple path for the launcher."; exit 1; }
mkdir -p -- "$(dirname -- "$entry")"
cat > "$entry" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Wiretap Ask Preview
Comment=Try application firewall prompts offline
Icon=security-high
Exec=/usr/bin/python3 -I "$PWD/demo.py"
Terminal=false
Categories=Network;Security;
DESKTOP
