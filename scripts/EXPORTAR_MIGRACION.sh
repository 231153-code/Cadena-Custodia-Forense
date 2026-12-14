#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
[[ $(hostname -s) == Ubuntu ]] || { echo 'Ejecutar SOLO en UBUNTU DESKTOP (origen).'; exit 1; }
base=/home/vboxuser/Descargas/cadena_custodia_actualizado/cadena_custodia
work=/home/vboxuser/migracion_custodia_v6
here=$(cd -- "$(dirname -- "$0")" && pwd)
[[ $(id -un) == vboxuser && -f "$here/IMPORTAR_MIGRACION.sh" ]]
mkdir -p "$work"; chmod 700 "$work"
# Confirm access before pausing the origin.
ssh -o StrictHostKeyChecking=yes vboxuser@192.168.1.13 'test "$(hostname -s)" = custodia-server && mkdir -p ~/migracion_custodia_v6 && chmod 700 ~/migracion_custodia_v6'
sudo -v
sudo bash -s -- "$base" "$work" <<'ROOT'
set -Eeuo pipefail
umask 077
base=$1; work=$2
exec 9>/run/lock/respaldo-custodia.lock
flock -n 9 || { echo 'Hay un respaldo en curso; no se detuvo el servicio.'; exit 1; }
systemctl is-active --quiet cadena-custodia
systemctl is-active --quiet respaldo-custodia.timer
systemctl is-active --quiet respaldo-custodia.service && { echo 'Respaldo en curso'; exit 1; }
files=("${base#/}" home/vboxuser/clave.txt etc/systemd/system/cadena-custodia.service etc/systemd/system/respaldo-custodia.service etc/systemd/system/respaldo-custodia.timer etc/systemd/system/respaldo-custodia.service.d usr/local/sbin/respaldo-custodia.sh usr/local/sbin/exportar-custodia.sh etc/nginx/sites-available/cadena-custodia etc/nginx/custodia-tls/ca.crt etc/nginx/custodia-tls/server.crt etc/nginx/custodia-tls/server.key etc/audit/rules.d/71-custodia-original.rules etc/ssh/sshd_config.d/90-custodia-backup.conf home/respaldo-custodia/.ssh/authorized_keys var/backups/cadena-custodia)
for f in "${files[@]}"; do test -e "/$f" || { echo "Falta /$f"; exit 1; }; done
[[ ! -e "$work/custodia-migracion.tar.gz" && ! -e "$work/custodia-migracion.tar.gz.sha256" ]] || { echo 'Ya existe un paquete; no se sobrescribe.'; exit 1; }
tmp=$(mktemp -d /var/tmp/custodia-migracion.XXXXXXXX)
final=0
cleanup(){ rc=$?; rm -rf -- "$tmp"; if (( ! final )); then systemctl enable --now cadena-custodia || true; systemctl enable --now respaldo-custodia.timer || true; fi; exit "$rc"; }
trap cleanup EXIT
systemctl stop respaldo-custodia.timer
systemctl stop cadena-custodia
(cd "$base" && runuser -u vboxuser -- python3 -B app.py --verify) > "$tmp/verificacion.json"
cat "$tmp/verificacion.json"
tar -czf "$tmp/custodia-migracion.tar.gz" -C / -- "${files[@]}"
(cd "$tmp" && sha256sum custodia-migracion.tar.gz > custodia-migracion.tar.gz.sha256)
install -o vboxuser -g vboxuser -m 600 "$tmp/custodia-migracion.tar.gz" "$tmp/custodia-migracion.tar.gz.sha256" "$work/"
# Prevent automatic restart of the old writer during cutover.
systemctl disable cadena-custodia respaldo-custodia.timer
final=1
ROOT
if ! scp -o StrictHostKeyChecking=yes "$work/custodia-migracion.tar.gz" "$work/custodia-migracion.tar.gz.sha256" "$here/IMPORTAR_MIGRACION.sh" vboxuser@192.168.1.13:/home/vboxuser/migracion_custodia_v6/; then
 echo 'Transferencia fallida. Origen permanece detenido para evitar divergencia.' >&2
 echo 'Para cancelar la migracion, en DESKTOP: sudo systemctl enable --now cadena-custodia respaldo-custodia.timer' >&2
 exit 1
fi
echo 'EXPORTACION Y TRANSFERENCIA COMPLETADAS. Origen detenido; no reactivarlo mientras SERVER pueda recibir escrituras.'
