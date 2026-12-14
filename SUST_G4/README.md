# P5 - Cadena de Custodia Forense y Log Inmutable

## Descripcion
Proyecto academico orientado a implementar un sistema de cadena de custodia forense, con registro de seguimientos, integracion con SUST y verificacion de integridad mediante hashes SHA-256.

## Tecnologias
- Java y Spring Boot
- Docker y Docker Compose
- Ubuntu Server
- systemd
- SQLite
- API REST y HTTPS
- SHA-256
- Python y Bash

## Arquitectura
La aplicacion se ejecuta en un contenedor Docker dentro de un servidor Ubuntu. systemd permite iniciar el contenedor durante el arranque. Docker administra la politica de reinicio del contenedor.

## Integracion SUST
El backend consulta el historial de seguimientos de SUST mediante una API REST protegida. Se verifico la consulta de un codigo de seguimiento y la recepcion de su estado e historial de eventos.

## Integridad
El sistema almacena observaciones de integridad con hashes SHA-256. Se comprobo la continuidad entre dos observaciones consecutivas mediante la comparacion del hash actual de la primera con el hash anterior de la segunda.

## Recuperacion ante fallos
Se termino controladamente el proceso Java mediante SIGKILL. Docker reinicio automaticamente el contenedor gracias a la politica unless-stopped. Posteriormente se comprobo que recupero el estado healthy.

## Verificacion
Scripts disponibles:
- scripts/verificar_estado.sh
- scripts/verificar_integridad.sh

## Estructura
- src/: copia del codigo fuente Java.
- fuente/: proyecto fuente utilizado para construir la aplicacion.
- systemd/: unidad de servicio.
- scripts/: scripts de verificacion.
- evidencias/: resultados de las pruebas.
- docs/: documentacion tecnica.
- slides/: presentacion.
- backups/: respaldos.

## Estado de las pruebas
Las pruebas realizadas se encuentran en la carpeta evidencias. Las mediciones corresponden al entorno de ejecucion utilizado y no representan una comparacion antes/despues.

## Proyecto academico
P5 - Cadena de Custodia Forense y Log Inmutable.
