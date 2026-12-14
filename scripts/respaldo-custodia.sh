#!/bin/bash
set -euo pipefail
umask 077

ORIGEN="/home/vboxuser/Descargas/cadena_custodia_actualizado/cadena_custodia"
DESTINO="/var/backups/cadena-custodia"
FECHA=$(date +%Y%m%d_%H%M%S)
ARCHIVO="custodia_${FECHA}.tar.gz"
SERVICIO="cadena-custodia.service"

exec 9>/run/lock/respaldo-custodia.lock
flock -n 9 || exit 1

ESTABA_ACTIVO=0

recuperar_servicio() {
    if [ "$ESTABA_ACTIVO" = "1" ]; then
        systemctl start "$SERVICIO"
    fi
    rm -f "$DESTINO/$ARCHIVO.tmp"
}

trap recuperar_servicio EXIT

if systemctl is-active --quiet "$SERVICIO"; then
    ESTABA_ACTIVO=1
    systemctl stop "$SERVICIO"
fi

tar -czf "$DESTINO/$ARCHIVO.tmp" \
    -C "$ORIGEN" \
    logs/cadena.log \
    logs/cadena.log.checkpoint \
    data/custodia.db \
    uploads \
    reports

if [ "$ESTABA_ACTIVO" = "1" ]; then
    systemctl start "$SERVICIO"
    ESTABA_ACTIVO=0
fi

tar -tzf "$DESTINO/$ARCHIVO.tmp" > /dev/null

mv "$DESTINO/$ARCHIVO.tmp" "$DESTINO/$ARCHIVO"

cd "$DESTINO"
sha256sum "$ARCHIVO" > "$ARCHIVO.sha256"
sha256sum -c "$ARCHIVO.sha256"

echo "Respaldo completado: $ARCHIVO"

# Conservar los siete respaldos verificados mas recientes
mapfile -t respaldos < <(
    find "$DESTINO" -maxdepth 1 -type f \
    -name 'custodia_*.tar.gz' -printf '%f\n' | sort -r
)

validos=0

for archivo in "${respaldos[@]}"; do
    if [ -f "$archivo.sha256" ] &&
       sha256sum -c --status "$archivo.sha256"; then
        validos=$((validos + 1))
        if [ "$validos" -gt 7 ]; then
            rm -- "$archivo" "$archivo.sha256"
        fi
    fi
done
