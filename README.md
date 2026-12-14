# Cadena de Custodia Forense y Log Inmutable — P5

**Manual de despliegue y uso | V6**  
UNAMBA · EPIIS · Sistemas Operativos · Diciembre de 2026

## 1. Propósito y requisitos

Microservicio REST en Python que registra evidencias y movimientos de entrega/recepción en JSONL encadenado mediante SHA-256. SQLite mantiene una proyección consultable; el checkpoint permite contrastar cantidad y último hash. Integración demostrada con el Centro de Conciliación Esperanza Viva (IHC G10, backend 3010).

Entorno final: Ubuntu Server 24.04.5 LTS, Python 3.12.3, VirtualBox, 2 vCPU, 4 GB de RAM asignada y disco virtual de 40 GB. Python utiliza la biblioteca estándar. Se requieren permisos sudo para configurar el sistema, Nginx, OpenSSH, auditd y almacenamiento ext4. En Windows se ejecutan Astro, Node.js y MySQL del proyecto IHC.

| Componente | Dirección o puerto |
|---|---|
| Windows, red privada | 192.168.56.1/24 |
| SERVER, Host-only | 192.168.56.10/24 |
| SERVER, NAT | DHCP (10.0.2.15 observado) |
| API Python interna | 127.0.0.1:8443 |
| Nginx HTTPS | custodia.home.arpa:443 |
| SSH / SFTP | 22 |
| Backend IHC / frontend | 3010 / 3000 |

No se necesita reenvío de puertos NAT. El acceso local usa Host-only, sin depender de la dirección asignada por el router Wi-Fi.

## 2. Preparación de Ubuntu Server

**WINDOWS — VirtualBox:** crear VM SERVER con Ubuntu Server 24.04 LTS; usar el nombre `custodia-server` y usuario `vboxuser`. Instalar OpenSSH. Adaptador 1: NAT; adaptador 2: solo-anfitrión, conectado. En el administrador de red Host-only, verificar IPv4 del anfitrión 192.168.56.1/24. Reservar 192.168.56.10 para SERVER, fuera del rango DHCP y sin duplicados.

**SERVER — consola local:** identificar interfaces antes de aplicar la configuración:

```bash
ip -br a
sudo netplan get
```

En el entorno final se usaron dos archivos Netplan. Si se configura una VM nueva con las mismas interfaces, crear el siguiente archivo (no duplicar definiciones preexistentes):

```bash
sudo nano /etc/netplan/01-red.yaml
```

```yaml
network:
  version: 2
  renderer: networkd
  ethernets:
    enp0s3:
      dhcp4: true
    enp0s8:
      dhcp4: false
      addresses: [192.168.56.10/24]
      optional: true
```

```bash
sudo chmod 600 /etc/netplan/01-red.yaml
sudo netplan generate && sudo netplan apply
sudo systemctl enable --now ssh
sudo timedatectl set-timezone America/Lima
sudo apt update
sudo apt install -y nginx auditd sqlite3 curl openssl unzip rsync
```

**WINDOWS — PowerShell:**

```powershell
ssh vboxuser@192.168.56.10
```

Verificar la huella SSH del servidor antes de aceptarla. A partir de aquí, los comandos Linux se ejecutan dentro de esa sesión, identificada por `vboxuser@custodia-server`.

## 3. Despliegue del microservicio

### 3.1. Migración de una instalación existente (procedimiento utilizado)

Los scripts `EXPORTAR_MIGRACION.sh` e `IMPORTAR_MIGRACION.sh` corresponden al paquete de migración V6. Preservan las rutas absolutas, evidencias, JSONL, SQLite, checkpoint y configuraciones. El exportador original utiliza la IP de transición 192.168.1.13, el hostname de origen `Ubuntu` y el usuario `vboxuser`; adaptar exclusivamente el destino del script si se utiliza otra red. No ejecutar sobre SERVER ya instalado.

**WINDOWS:** detener el backend IHC antes de exportar para impedir nuevas escrituras. **UBUNTU DESKTOP (origen):** descomprimir el paquete y ejecutar:

```bash
bash EXPORTAR_MIGRACION.sh
```

El script verifica integridad, detiene el servicio y temporizador antiguos, crea un archivo restringido y transfiere los datos por SCP. No reactivar el origen mientras el destino acepte escrituras.

**SERVER (destino nuevo):**

```bash
cd ~/migracion_custodia_v6
sha256sum -c custodia-migracion.tar.gz.sha256
bash IMPORTAR_MIGRACION.sh
```

El importador exige destino vacío, verifica el respaldo, conserva rutas, configura servicios, TLS, auditoría y SFTP. El paquete de migración contiene información privada: no debe subirse al repositorio público. La CA privada permanece en el origen protegido. Si falla la importación, mantener detenido el destino y revisar antes de reintentar; no permitir dos escritores independientes.

### 3.2. Instalación limpia para una demostración nueva

Esta alternativa parte de código sin datos reales; no es un procedimiento de restauración. Copiar `app.py`, `database.py` y `config.py` de V6 desde `src/` del repositorio a la ruta siguiente, como usuario vboxuser:

```bash
BASE="$HOME/Descargas/cadena_custodia_actualizado/cadena_custodia"
mkdir -p "$BASE"
cp src/app.py src/database.py src/config.py "$BASE/"
cd "$BASE"
sed -i 's/^HOST = .*/HOST = "127.0.0.1"/' config.py
```

Ejecutar los comandos de creación de clave solamente si no existe `~/clave.txt`. Nunca imprimirla ni compartirla.

```bash
(umask 077; set -C; openssl rand -hex 32 > ~/clave.txt)
chmod 600 ~/clave.txt
python3 app.py --verify
```

Crear el lanzador del servicio (como administrador):

```bash
sudo tee /usr/local/sbin/iniciar-custodia-migrada.sh >/dev/null <<'SH'
#!/bin/bash
set -euo pipefail
export CUSTODIA_API_KEY="$(cat /home/vboxuser/clave.txt)"
[[ -n "$CUSTODIA_API_KEY" ]]
exec /usr/bin/python3 -u app.py
SH
sudo chmod 755 /usr/local/sbin/iniciar-custodia-migrada.sh
```

Crear `/etc/systemd/system/cadena-custodia.service` con la unidad utilizada en SERVER:

```ini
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
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now cadena-custodia
sudo systemctl status cadena-custodia --no-pager
```

La unidad reinicia el proceso ante fallos, no ante una parada administrativa. V6 limita a 8 trabajadores HTTP y establece backlog 128 y timeout de socket de 30 s; no equivale a una cuota CPU/RAM de cgroups.

### 3.3. Seguridad y proxy HTTPS

En instalación limpia, crear el registro mediante el arranque anterior antes de aplicar append-only:

```bash
sudo chattr +a "$BASE/logs/cadena.log"
lsattr "$BASE/logs/cadena.log"
printf '%s\n' "-w $BASE/logs/cadena.log -p wa -k custodia_original" | sudo tee /etc/audit/rules.d/71-custodia-original.rules
sudo augenrules --load
sudo auditctl -l
```

`chattr +a` restringe la modificación y eliminación ordinarias; un administrador privilegiado puede retirarlo. El checkpoint local no es una firma ni un anclaje externo invulnerable.

Para una instalación limpia, aprovisionar una CA privada y un certificado de servidor firmado por ella con SAN DNS `custodia.home.arpa`. Ejemplo de generación para laboratorio (no ejecutar sobre certificados existentes):

```bash
sudo install -d -m 700 /root/custodia-ca
sudo install -d -m 755 /etc/nginx/custodia-tls
sudo openssl req -x509 -newkey rsa:3072 -nodes -days 3650 \
  -keyout /root/custodia-ca/ca.key \
  -out /etc/nginx/custodia-tls/ca.crt -subj '/CN=Custodia CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign'
sudo chmod 600 /root/custodia-ca/ca.key
sudo openssl req -new -newkey rsa:3072 -nodes \
  -keyout /etc/nginx/custodia-tls/server.key \
  -out /root/custodia-ca/server.csr -subj '/CN=custodia.home.arpa'
printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
  'keyUsage=critical,digitalSignature,keyEncipherment' \
  'extendedKeyUsage=serverAuth' \
  'subjectAltName=DNS:custodia.home.arpa' | sudo tee /root/custodia-ca/server.ext
sudo openssl x509 -req -in /root/custodia-ca/server.csr \
  -CA /etc/nginx/custodia-tls/ca.crt -CAkey /root/custodia-ca/ca.key \
  -CAcreateserial -days 365 -sha256 -extfile /root/custodia-ca/server.ext \
  -out /etc/nginx/custodia-tls/server.crt
sudo chmod 600 /etc/nginx/custodia-tls/server.key
```

Crear `/etc/nginx/sites-available/cadena-custodia`:

```nginx
server {
    listen 443 ssl;
    server_name custodia.home.arpa;
    ssl_certificate /etc/nginx/custodia-tls/server.crt;
    ssl_certificate_key /etc/nginx/custodia-tls/server.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    client_max_body_size 40M;
    location / {
        proxy_pass http://127.0.0.1:8443;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_connect_timeout 5s;
        proxy_send_timeout 120s;
        proxy_read_timeout 120s;
    }
}
```

En una VM dedicada, habilitar el sitio y quitar el enlace del sitio predeterminado:

```bash
sudo ln -sfn /etc/nginx/sites-available/cadena-custodia \
  /etc/nginx/sites-enabled/cadena-custodia
sudo rm -f /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl enable --now nginx
sudo systemctl reload nginx
```

## 4. Manual de operación e integración

**WINDOWS — PowerShell como administrador:** editar el archivo hosts con `notepad C:\Windows\System32\drivers\etc\hosts` y mantener una sola entrada:

```text
192.168.56.10 custodia.home.arpa
```

```powershell
ipconfig /flushdns
Test-NetConnection custodia.home.arpa -Port 443
```

Copiar únicamente el certificado público de la CA al backend IHC (en una nueva instalación):

```powershell
cd "$HOME\Downloads\EsperanzaViva2\backend-node"
scp vboxuser@192.168.56.10:/etc/nginx/custodia-tls/ca.crt custodia-ca.crt
$env:NODE_EXTRA_CA_CERTS = "$PWD\custodia-ca.crt"
npm run start
```

El backend debe conservar su configuración privada de custodia con URL `https://custodia.home.arpa` y la misma clave API que SERVER. No publicar `.env`. En una segunda terminal Windows:

```powershell
cd "$HOME\Downloads\EsperanzaViva2\frontend-astro"
npm run dev
```

Abrir `http://localhost:3000` con MySQL y backend activos. En el flujo IHC se registra documentación, se asigna el expediente al conciliador, se registran entregas/recepciones y se descarga el acta desde el rol autorizado. Si una evidencia no supera la verificación, no debe entregarse el archivo como íntegro.

## 5. Contrato REST y pruebas

Todas las peticiones requieren `X-API-Key`. La API acepta JSON UTF-8. La cabecera opcional `Idempotency-Key` admite UUID para cargas Base64 y movimientos; reutilizarla solo para la misma operación y contenido.

| Método | Endpoint | Uso |
|---|---|---|
| GET | `/salud` | Disponibilidad básica |
| GET | `/estado` | Estado e integridad |
| GET | `/cadena?limit=100&offset=0` | Historial paginado (máximo 500) |
| POST | `/evidencias` | Registrar evidencia |
| GET | `/evidencias/{id}` | Consultar evidencia |
| GET | `/evidencias/{id}/verificar` | Verificar evidencia |
| POST | `/evidencias/{id}/movimientos` | Entrega o recepción |
| GET | `/verificar` | Integridad global y reporte |
| POST | `/reportes` | Generar reporte TXT |

**SERVER — SSH:** los siguientes comandos no muestran la clave. Desactivar trazas de shell si estuvieran habilitadas. Usar una CA confiable, nunca `curl -k`.

```bash
CA=/etc/nginx/custodia-tls/ca.crt
URL=https://custodia.home.arpa
curl -sS --cacert "$CA" --resolve custodia.home.arpa:443:127.0.0.1 \
  -H "X-API-Key: $(cat ~/clave.txt)" "$URL/verificar" | python3 -m json.tool
```

Resultado de referencia final (13/12/2026): 40 evidencias, 42 movimientos, 82 eventos, 0 hashes externos; `chain_integrity`, `checkpoint_integrity`, `file_integrity` y `database_consistent` verdaderos; `final_result: ÍNTEGRO`. Los conteos cambian con el uso.

Prueba de autenticación sin clave (esperar HTTP 401):

```bash
curl -sS --cacert "$CA" --resolve custodia.home.arpa:443:127.0.0.1 \
  -o /dev/null -w 'HTTP %{http_code}\n' "$URL/salud"
```

Ejemplo de registro **solo en una instalación de demostración separada**, no en el historial de entrega. El contenido Base64 representa un texto de prueba; se calcula su SHA-256 en el servicio. Tamaño máximo decodificado: 25 MiB.

```bash
curl -sS -X POST http://127.0.0.1:8443/evidencias \
  -H "X-API-Key: $(cat ~/clave.txt)" \
  -H 'Content-Type: application/json' \
  -d '{"name":"Demo","description":"Prueba controlada","responsible":"Operador demo","file_name":"demo.txt","file_base64":"RGVtbyBmb3JlbnNlCg=="}'
```

Copiar el `evidence_id` devuelto y sustituir `ID_REAL`:

```bash
ID=ID_REAL
curl -sS -H "X-API-Key: $(cat ~/clave.txt)" \
  "http://127.0.0.1:8443/evidencias/$ID/verificar"
curl -sS -X POST "http://127.0.0.1:8443/evidencias/$ID/movimientos" \
  -H "X-API-Key: $(cat ~/clave.txt)" -H 'Content-Type: application/json' \
  -d '{"operation":"recepcion","responsible":"Operador demo","description":"Recepcion de prueba"}'
```

HTTP 201 indica creación; 400 datos inválidos; 401 autenticación fallida; 404 recurso ausente; 409 conflicto de integridad; 413 tamaño excesivo; 422 error de evidencia; 503 error de almacenamiento. La verificación global puede devolver HTTP 200 con resultado no íntegro: evaluar siempre el JSON.

## 6. Administración y sustentación

**SERVER — SSH:**

```bash
systemctl is-active cadena-custodia nginx auditd ssh respaldo-custodia.timer
systemctl status cadena-custodia --no-pager
sudo ss -tlnp | grep -E ':(22|443|8443)\b'
systemctl show cadena-custodia -p MainPID -p MemoryCurrent -p CPUUsageNSec -p TasksCurrent
sudo auditctl -l
lsattr ~/Descargas/cadena_custodia_actualizado/cadena_custodia/logs/cadena.log
sudo ausearch -k custodia_original -i | tail -n 20
```

El puerto 8443 debe escuchar exclusivamente en 127.0.0.1. El puerto 443 lo atiende Nginx. Para una prueba de recuperación ante fallo, usar una ventana de mantenimiento, sin escrituras activas y con respaldo previo. El evaluador solicita simular `kill -9`; esta secuencia es una guía para la demostración, no una afirmación de que se ejecutó en SERVER:

```bash
systemctl show cadena-custodia -p MainPID -p NRestarts
sudo systemctl kill --kill-who=main --signal=SIGKILL cadena-custodia
sleep 5
systemctl show cadena-custodia -p MainPID -p NRestarts
systemctl is-active cadena-custodia
```

Repetir la verificación global del apartado 5. No simular una caída durante una escritura: una interrupción entre JSONL, checkpoint y SQLite puede requerir reconciliación autorizada. No usar `--repair-incomplete-tail` ni `--init-checkpoint` para ocultar inconsistencias.

## 7. Respaldos y recuperación

En el despliegue migrado se conservaron `respaldo-custodia.service`, `respaldo-custodia.timer`, los scripts `/usr/local/sbin/respaldo-custodia.sh` y `exportar-custodia.sh`, y la cuenta SFTP restringida `respaldo-custodia`. El temporizador genera el respaldo a las 02:00 hora de Lima; la tarea Windows descarga a las 03:00. La instalación limpia del apartado 3.2 no configura por sí sola estos componentes; para reproducirlos se requieren los scripts y unidades del despliegue o una migración autorizada.

**SERVER:** generar respaldo en una ventana sin operaciones activas (el servicio se detiene brevemente):

```bash
sudo systemctl start respaldo-custodia.service
systemctl show respaldo-custodia.service -p Result -p ExecMainStatus
systemctl list-timers --all respaldo-custodia.timer --no-pager
sudo ls -lh /var/lib/custodia-export/
```

**WINDOWS — PowerShell:** la clave privada SFTP reside localmente en `$HOME\.ssh\custodia_backup`. La tarea `RespaldoExternoCustodia` ejecuta el script `C:\Respaldos_Custodia\descargar_custodia.ps1`, apuntando a 192.168.56.10. Comprobar:

```powershell
sftp -o BatchMode=yes -o IdentitiesOnly=yes -i "$HOME\.ssh\custodia_backup" respaldo-custodia@192.168.56.10
```

En el prompt `sftp>` ejecutar `ls -lh` y `exit`. Luego:

```powershell
Start-ScheduledTask -TaskName "RespaldoExternoCustodia"
Get-ScheduledTaskInfo -TaskName "RespaldoExternoCustodia"
Get-Content C:\Respaldos_Custodia\transferencias.log -Tail 5
```

Confirmar ejecución terminada, código 0 y entrada INTEGRO correspondiente al nuevo archivo. La tarea necesita Windows y SERVER disponibles y acceso de la cuenta al certificado EFS; conservar el PFX de recuperación fuera del repositorio.

Para restauración, validar primero `sha256sum -c archivo.tar.gz.sha256` en un entorno aislado. Extraer a una carpeta protegida; comprobar los hashes de los documentos y la base SQLite. No sobrescribir la cadena activa. Las rutas absolutas históricas deben preservarse en una restauración definitiva. Si solo SQLite resulta inconsistente y JSONL y checkpoint son válidos, detener el servicio, respaldar los datos y ejecutar `python3 app.py --recover-db` como vboxuser; verificar con `python3 app.py --verify` antes de reiniciar. Esta operación no repara evidencias alteradas.

## 8. Diagnóstico y entrega del repositorio

| Incidencia | Acción |
|---|---|
| SSH no conecta | Revisar VM encendida, IP privada y puerto 22 |
| HTTPS falla | Revisar hosts, `nginx -t`, CA y nombre TLS |
| HTTP 401 | Revisar clave local y configuración privada del cliente |
| HTTP 409 / no íntegro | Detener escrituras, conservar registros y revisar reporte |
| Servicio inactivo | `journalctl -u cadena-custodia -n 50 --no-pager` |
| Respaldo falla | `journalctl -u respaldo-custodia -n 50 --no-pager` |

Organización solicitada: `src/` (Python), `systemd/` (unidades), `scripts/` (automatización y setup), `docs/` (informe PDF), `slides/` (presentación) y `README.md` (este manual). Los archivos de despliegue deben ser copias revisadas y sin secretos; el repositorio público no debe contener `clave.txt`, `.env`, `*.key`, `*.pfx`, llaves SSH, evidencias reales, SQLite, JSONL, reportes con datos personales ni archivos de respaldo/migración. Usar datos sintéticos para ejemplos. No subir la carpeta completa de producción.

Este manual documenta los comandos de operación del despliegue realizado y una receta de instalación limpia del núcleo; esta última no reemplaza el instalador de migración ni constituye una nueva prueba ejecutada en el servidor.
