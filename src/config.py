"""Project configuration."""

import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
HOST = "127.0.0.1"
PORT = 8443
LOG_PATH = BASE_DIR / "logs" / "cadena.log"
DATABASE_PATH = BASE_DIR / "data" / "custodia.db"
REPORTS_DIR = BASE_DIR / "reports"
FILE_HASH_CHUNK_SIZE = 1024 * 1024
MAX_REQUEST_BYTES = 1024 * 1024
UPLOADS_DIR = BASE_DIR / "uploads"
MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # tamaño máximo del archivo ya decodificado
# Base64 aumenta el tamaño ~33 %; se deja margen para el resto del JSON.
MAX_UPLOAD_REQUEST_BYTES = (MAX_UPLOAD_BYTES * 4) // 3 + 64 * 1024
MAX_PAGE_SIZE = 500

# Clave que los otros sistemas envían en el encabezado X-API-Key.
# Se define fuera del código:  export CUSTODIA_API_KEY="una-clave-larga-y-aleatoria"
API_KEY = os.environ.get("CUSTODIA_API_KEY", "")
