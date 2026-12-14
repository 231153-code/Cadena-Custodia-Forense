#!/bin/bash
set -euo pipefail
export CUSTODIA_API_KEY="$(cat /home/vboxuser/clave.txt)"
[[ -n "$CUSTODIA_API_KEY" ]]
exec /usr/bin/python3 -u app.py
