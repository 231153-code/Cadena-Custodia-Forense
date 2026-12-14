#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $(hostname -s) == custodia-server ]] || { echo 'Ejecutar SOLO en SERVER.'; exit 1; }
if [[ $EUID != 0 ]]; then exec sudo bash "$(realpath "$0")"; fi
work=/home/vboxuser/migracion_custodia_v6
base=/home/vboxuser/Descargas/cadena_custodia_actualizado/cadena_custodia
cd "$work"
sha256sum -c custodia-migracion.tar.gz.sha256
[[ ! -e "$base" && ! -e /etc/systemd/system/cadena-custodia.service && ! -e /home/vboxuser/clave.txt ]] || { echo 'Destino no vacio: se cancela para no sobrescribir datos.'; exit 1; }
for cmd in python3 nginx auditctl sshd curl chattr; do command -v "$cmd" >/dev/null; done
# Stage the archive before copying selected paths into the destination.
stage=$(mktemp -d /var/tmp/custodia-import.XXXXXXXX)
success=0
cleanup(){ rc=$?; rm -rf -- "$stage"; if (( ! success )); then systemctl stop cadena-custodia respaldo-custodia.timer 2>/dev/null || true; echo 'Importacion no completada. No activar el origen y destino a la vez. No reejecutar sin revisar.' >&2; fi; exit "$rc"; }
trap cleanup EXIT
tar -xzf custodia-migracion.tar.gz -C "$stage" --no-same-owner
# Verify key and configuration without printing credentials.
test -s "$stage/home/vboxuser/clave.txt"
mkdir -p "$(dirname "$base")"
cp -a "$stage/${base#/}" "$base"
chown vboxuser:vboxuser /home/vboxuser/Descargas "$(dirname "$base")"
chown -R vboxuser:vboxuser "$base"
install -o vboxuser -g vboxuser -m 600 "$stage/home/vboxuser/clave.txt" /home/vboxuser/clave.txt
# Keep the exact absolute evidence paths and check compatibility with Python 3.12.
(cd "$base" && runuser -u vboxuser -- python3 -B app.py --verify)
chattr +a "$base/logs/cadena.log"
# Use a known fail-closed startup wrapper, rather than assuming source-specific dependencies.
install -d -m 755 /usr/local/sbin
cat > /usr/local/sbin/iniciar-custodia-migrada.sh <<'START'
#!/bin/bash
set -euo pipefail
export CUSTODIA_API_KEY="$(cat /home/vboxuser/clave.txt)"
[[ -n "$CUSTODIA_API_KEY" ]]
exec /usr/bin/python3 -u app.py
START
chmod 755 /usr/local/sbin/iniciar-custodia-migrada.sh
cat > /etc/systemd/system/cadena-custodia.service <<'UNIT'
[Unit]
Description=Cadena de Custodia V6
After=network.target
[Service]
Type=simple
User=vboxuser
Group=vboxuser
WorkingDirectory=/home/vboxuser/Descargas/cadena_custodia_actualizado/cadena_custodia
ExecStart=/usr/local/sbin/iniciar-custodia-migrada.sh
Restart=on-failure
RestartSec=3
UMask=0077
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
UNIT
for f in respaldo-custodia.service respaldo-custodia.timer; do install -m 644 "$stage/etc/systemd/system/$f" "/etc/systemd/system/$f"; done
install -d -m 755 /etc/systemd/system/respaldo-custodia.service.d
install -m 644 "$stage/etc/systemd/system/respaldo-custodia.service.d/exportacion.conf" /etc/systemd/system/respaldo-custodia.service.d/exportacion.conf
for f in respaldo-custodia.sh exportar-custodia.sh; do install -m 700 "$stage/usr/local/sbin/$f" "/usr/local/sbin/$f"; bash -n "/usr/local/sbin/$f"; done
install -d -m 700 /var/backups/cadena-custodia
cp -a "$stage/var/backups/cadena-custodia/." /var/backups/cadena-custodia/
chown -R root:root /var/backups/cadena-custodia
# Dedicated read-only SFTP account; do not copy server SSH host keys.
if ! id respaldo-custodia >/dev/null 2>&1; then useradd --system --create-home --shell /usr/sbin/nologin respaldo-custodia; fi
install -d -o root -g root -m 755 /home/respaldo-custodia /home/respaldo-custodia/.ssh
install -o root -g root -m 644 "$stage/home/respaldo-custodia/.ssh/authorized_keys" /home/respaldo-custodia/.ssh/authorized_keys
install -d -o root -g respaldo-custodia -m 750 /var/lib/custodia-export
install -m 644 "$stage/etc/ssh/sshd_config.d/90-custodia-backup.conf" /etc/ssh/sshd_config.d/90-custodia-backup.conf
sshd -t
# TLS: retain CA public certificate and server identity only.
install -d -m 755 /etc/nginx/custodia-tls
for f in ca.crt server.crt; do install -m 644 "$stage/etc/nginx/custodia-tls/$f" "/etc/nginx/custodia-tls/$f"; done
install -m 600 "$stage/etc/nginx/custodia-tls/server.key" /etc/nginx/custodia-tls/server.key
install -m 644 "$stage/etc/nginx/sites-available/cadena-custodia" /etc/nginx/sites-available/cadena-custodia
ln -sfn /etc/nginx/sites-available/cadena-custodia /etc/nginx/sites-enabled/cadena-custodia
rm -f /etc/nginx/sites-enabled/default
nginx -t
install -m 644 "$stage/etc/audit/rules.d/71-custodia-original.rules" /etc/audit/rules.d/71-custodia-original.rules
augenrules --load
systemctl daemon-reload
systemctl reload ssh
systemctl enable --now cadena-custodia
sleep 2
systemctl is-active --quiet cadena-custodia
systemctl enable --now nginx
systemctl reload nginx
# Check that direct HTTP is confined to localhost and auth is mandatory.
ss -ltn | grep -q '127.0.0.1:8443'
if ss -ltn | grep -Eq '(0\.0\.0\.0|\*|\[::\]):8443'; then echo 'Puerto interno expuesto'; exit 1; fi
[[ $(curl --max-time 10 -sS --cacert /etc/nginx/custodia-tls/ca.crt --resolve custodia.home.arpa:443:127.0.0.1 -o /dev/null -w '%{http_code}' https://custodia.home.arpa/estado) == 401 ]]
runuser -u vboxuser -- python3 - <<'PY'
import ssl, urllib.request, json
from pathlib import Path
ctx=ssl.create_default_context(cafile='/etc/nginx/custodia-tls/ca.crt')
# Resolve only this local test to loopback, retaining hostname TLS verification.
import socket
real=socket.getaddrinfo
socket.getaddrinfo=lambda host,*a,**k: real('127.0.0.1' if host=='custodia.home.arpa' else host,*a,**k)
req=urllib.request.Request('https://custodia.home.arpa/verificar', headers={'X-API-Key':Path('/home/vboxuser/clave.txt').read_text().strip()})
with urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx)).open(req,timeout=30) as r: data=json.load(r)
print(json.dumps(data,ensure_ascii=False,indent=2))
assert data['final_result']=='ÍNTEGRO'
PY
systemctl enable --now respaldo-custodia.timer
/usr/local/sbin/exportar-custodia.sh
success=1
echo 'IMPORTACION COMPLETADA. SERVER verificado. Falta redirigir Windows y comprobar SFTP.'
