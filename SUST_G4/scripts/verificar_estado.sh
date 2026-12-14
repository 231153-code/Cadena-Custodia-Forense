#!/bin/bash
set -e

echo "========== SERVICIO SYSTEMD =========="
systemctl is-enabled custodia.service
systemctl is-active custodia.service

echo
echo "========== CONTENEDOR =========="
docker inspect custodia-app \
  --format 'Estado={{.State.Status}} Salud={{.State.Health.Status}} Reinicios={{.RestartCount}}'

echo
echo "========== RECURSOS =========="
docker stats custodia-app --no-stream \
  --format 'CPU={{.CPUPerc}} Memoria={{.MemUsage}} PIDs={{.PIDs}}'

echo
echo "========== PROCESO JAVA =========="
docker top custodia-app
