#!/bin/bash
set -e

sudo python3 - <<'PY'
import sqlite3

db = "/var/lib/docker/volumes/cadena-custodia_custodia_db/_data/sust-custodia.db"
source = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
memory = sqlite3.connect(":memory:")
source.backup(memory)
source.close()

rows = memory.execute("""
    SELECT previous_sha256, history_sha256, history_event_count
    FROM sust_tracking_integrity
    ORDER BY observed_at ASC
""").fetchall()

print("Observaciones registradas:", len(rows))

if len(rows) >= 2:
    valid = rows[-2][1] == rows[-1][0]
    print("Continuidad H1-H2:", valid)
    print("Resultado:", "CADENA CONTINUA" if valid else "NO COINCIDE")
else:
    print("No hay suficientes observaciones.")

memory.close()
PY
