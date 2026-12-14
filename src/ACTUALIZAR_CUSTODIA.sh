#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
origen="$(cd -- "$(dirname -- "$0")" && pwd)"
if [[ $EUID != 0 ]]; then
    exec sudo flock -n /run/lock/respaldo-custodia.lock bash "$origen/ACTUALIZAR_CUSTODIA.sh"
fi
destino=/home/vboxuser/Descargas/cadena_custodia_actualizado/cadena_custodia
servicio=cadena-custodia.service
[[ "$origen" != "$destino" && -f "$destino/config.py" && -f "$destino/logs/cadena.log.checkpoint" && -f "$destino/data/custodia.db" ]]
# Validate without using the installed credentials or data.
(cd "$origen" && runuser -u vboxuser -- env -u CUSTODIA_API_KEY python3 -B -m unittest discover -s tests)
systemctl is-active --quiet "$servicio" || { echo 'Servicio original no activo; no se actualizó.'; exit 1; }
respaldo=$(mktemp -d /var/backups/custodia-codigo-v5.XXXXXXXX)
cp -a "$destino/app.py" "$destino/database.py" "$respaldo/"
restaurar=1
finalizar() {
    rc=$?
    if (( restaurar )); then
        systemctl stop "$servicio" || true
        cp -a "$respaldo/app.py" "$respaldo/database.py" "$destino/"
        systemctl start "$servicio" || true
        echo "Actualización no completada; código previo restaurado. Respaldo: $respaldo" >&2
    fi
    exit "$rc"
}
trap finalizar EXIT
systemctl stop "$servicio"
(cd "$destino" && runuser -u vboxuser -- python3 -B app.py --verify)
install -o vboxuser -g vboxuser -m 644 "$origen/app.py" "$destino/app.py"
install -o vboxuser -g vboxuser -m 644 "$origen/database.py" "$destino/database.py"
(cd "$destino" && runuser -u vboxuser -- python3 -B app.py --verify)
systemctl start "$servicio"
sleep 2
systemctl is-active --quiet "$servicio"
# An unauthenticated request must be rejected; no credential is read by installer.
[[ $(curl --max-time 10 -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:8443/estado) == 401 ]]
restaurar=0
printf 'V6 instalada. Configuración y datos conservados. Código anterior: %s\n' "$respaldo"
