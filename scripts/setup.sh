#!/usr/bin/env bash
# Instalación limpia del núcleo y HTTPS. Solo VM dedicada y nueva.
set -Eeuo pipefail
umask 077
[[ $EUID == 0 ]] || exec sudo bash "$0" "$@"
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
base=/home/vboxuser/Descargas/cadena_custodia_actualizado/cadena_custodia
[[ $(id -u vboxuser) != 0 ]]
for x in "$base" /home/vboxuser/clave.txt /etc/systemd/system/cadena-custodia.service /etc/nginx/custodia-tls /root/custodia-ca; do
  [[ ! -e "$x" ]] || { echo "Destino no vacío: $x" >&2; exit 1; }
done
apt-get update
apt-get install -y python3 nginx auditd sqlite3 curl openssl openssh-server
install -d -o vboxuser -g vboxuser -m 750 /home/vboxuser/Descargas "$(dirname "$base")" "$base"
for f in app.py database.py config.py; do install -o vboxuser -g vboxuser -m 640 "$repo/src/$f" "$base/$f"; done
runuser -u vboxuser -- bash -c 'umask 077; set -C; openssl rand -hex 32 > /home/vboxuser/clave.txt'
(cd "$base" && runuser -u vboxuser -- python3 -B app.py --verify)
chattr +a "$base/logs/cadena.log"
install -m 640 "$repo/scripts/71-custodia-original.rules" /etc/audit/rules.d/71-custodia-original.rules
augenrules --load
install -m 755 "$repo/scripts/iniciar-custodia-migrada.sh" /usr/local/sbin/iniciar-custodia-migrada.sh
install -m 644 "$repo/systemd/cadena-custodia.service" /etc/systemd/system/cadena-custodia.service
install -d -m 700 /root/custodia-ca
install -d -m 755 /etc/nginx/custodia-tls
openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -keyout /root/custodia-ca/ca.key -out /etc/nginx/custodia-tls/ca.crt -subj '/CN=Custodia CA' -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
openssl req -new -newkey rsa:3072 -nodes -keyout /etc/nginx/custodia-tls/server.key -out /root/custodia-ca/server.csr -subj '/CN=custodia.home.arpa'
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:custodia.home.arpa' > /root/custodia-ca/server.ext
openssl x509 -req -in /root/custodia-ca/server.csr -CA /etc/nginx/custodia-tls/ca.crt -CAkey /root/custodia-ca/ca.key -CAcreateserial -days 365 -sha256 -extfile /root/custodia-ca/server.ext -out /etc/nginx/custodia-tls/server.crt
chmod 644 /etc/nginx/custodia-tls/{ca,server}.crt
chmod 600 /etc/nginx/custodia-tls/server.key /root/custodia-ca/ca.key
install -m 644 "$repo/scripts/nginx-custodia.conf" /etc/nginx/sites-available/cadena-custodia
ln -sfn /etc/nginx/sites-available/cadena-custodia /etc/nginx/sites-enabled/cadena-custodia
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl daemon-reload
systemctl enable --now cadena-custodia nginx ssh
systemctl reload nginx
systemctl is-active cadena-custodia nginx
[[ $(curl --retry 5 --retry-connrefused --max-time 10 -sS --cacert /etc/nginx/custodia-tls/ca.crt --resolve custodia.home.arpa:443:127.0.0.1 -o /dev/null -w '%{http_code}' https://custodia.home.arpa/estado) == 401 ]]
echo 'Núcleo y HTTPS instalados. Configurar red, cliente y respaldos según README.'
