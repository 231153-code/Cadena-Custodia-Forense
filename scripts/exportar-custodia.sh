#!/bin/bash
set -euo pipefail
umask 027

ORIGEN="/var/backups/cadena-custodia"
DESTINO="/var/lib/custodia-export"

exec 9>/run/lock/respaldo-custodia.lock
flock 9

cd "$ORIGEN"

for archivo in custodia_*.tar.gz; do
    [ -f "$archivo" ] || continue
    [ -f "$archivo.sha256" ] || continue

    if sha256sum -c --status "$archivo.sha256"; then
        install -o root -g respaldo-custodia -m 640 \
            "$archivo" "$DESTINO/.$archivo.tmp"

        mv -f "$DESTINO/.$archivo.tmp" "$DESTINO/$archivo"

        install -o root -g respaldo-custodia -m 640 \
            "$archivo.sha256" "$DESTINO/.$archivo.sha256.tmp"

        mv -f "$DESTINO/.$archivo.sha256.tmp" \
            "$DESTINO/$archivo.sha256"

        echo "Exportado correctamente: $archivo"
    fi
done

# Retirar exportaciones antiguas que ya no estan en el origen
for ruta in "$DESTINO"/custodia_*.tar.gz; do
    [ -f "$ruta" ] || continue
    nombre=$(basename "$ruta")

    if [ ! -f "$ORIGEN/$nombre" ]; then
        rm -f -- "$ruta" "$ruta.sha256"
        echo "Exportacion antigua retirada: $nombre"
    fi
done
