"""HTTP API and command-line entry point for the custody project."""

from __future__ import annotations

import argparse
import base64
import binascii
import hmac
import json
import re
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http import HTTPStatus
from typing import Callable
from urllib.parse import parse_qs, unquote, urlsplit

import config as app_config
from config import (
    HOST,
    MAX_PAGE_SIZE,
    MAX_REQUEST_BYTES,
    MAX_UPLOAD_BYTES,
    MAX_UPLOAD_REQUEST_BYTES,
    PORT,
)
from database import CustodyError, CustodyStore, LogIntegrityError

ID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def _required_string(payload: dict, key: str, maximum: int) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"'{key}' es obligatorio y debe ser texto no vacío.")
    value = value.strip()
    if len(value) > maximum:
        raise ValueError(f"'{key}' supera el máximo de {maximum} caracteres.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"'{key}' contiene texto Unicode inválido.") from exc
    return value


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Clave JSON duplicada: {key}")
        result[key] = value
    return result


class CustodyHandler(BaseHTTPRequestHandler):
    server_version = "CadenaCustodia/1.0"

    @property
    def store(self) -> CustodyStore:
        return self.server.store  # type: ignore[attr-defined]

    def _send_json(self, status: int, value: dict) -> None:
        data = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        try:
            default_message = HTTPStatus(code).phrase
        except ValueError:
            default_message = "Error HTTP"
        self._send_json(code, {"error": explain or message or default_message})

    def _read_json(self, max_bytes: int = MAX_REQUEST_BYTES) -> dict:
        if self.headers.get_content_type() != "application/json":
            raise ValueError("Content-Type debe ser application/json.")
        raw_length = self.headers.get("Content-Length")
        if raw_length is None or not raw_length.isdigit():
            raise ValueError("Content-Length válido es obligatorio.")
        length = int(raw_length)
        if length > max_bytes:
            raise OverflowError("El cuerpo de la solicitud supera el límite permitido.")
        try:
            payload = json.loads(
                self.rfile.read(length).decode("utf-8"),
                object_pairs_hook=_unique_object,
            )
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError(f"JSON inválido: {exc}") from exc
        if not isinstance(payload, dict):
            raise ValueError("El cuerpo JSON debe ser un objeto.")
        return payload

    def _authorized(self) -> bool:
        """Valida X-API-Key. Si no hay clave configurada, la API queda abierta (solo pruebas)."""
        expected = app_config.API_KEY
        if not expected:
            return True
        received = self.headers.get("X-API-Key", "")
        if hmac.compare_digest(received.encode("utf-8"), expected.encode("utf-8")):
            return True
        self.close_connection = True
        self._send_json(401, {"error": "Falta o es inválido el encabezado X-API-Key."})
        return False

    def do_GET(self) -> None:
        if not self._authorized():
            return
        parsed = urlsplit(self.path)
        path = unquote(parsed.path)
        try:
            if path == "/salud":
                self._send_json(200, {"status": "ok"})
                return
            if path == "/estado":
                verification = self.store.verify()
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "cadena-custodia",
                        "host": HOST,
                        "port": PORT,
                        "integrity": verification["final_result"],
                    },
                )
                return
            if path == "/cadena":
                params = parse_qs(parsed.query)
                limit = int(params.get("limit", ["100"])[0])
                offset = int(params.get("offset", ["0"])[0])
                if not 1 <= limit <= MAX_PAGE_SIZE or offset < 0:
                    raise ValueError(f"limit debe estar entre 1 y {MAX_PAGE_SIZE}; offset debe ser >= 0.")
                self._send_json(200, {"events": self.store.list_events(limit, offset), "limit": limit, "offset": offset})
                return
            if path == "/verificar":
                result = self.store.verify()
                report_path = self.store.create_report()
                result["report_file"] = str(report_path)
                self._send_json(200, result)
                return
            if path.startswith("/evidencias/"):
                evidence_id = path.removeprefix("/evidencias/")
                individual = evidence_id.endswith("/verificar")
                if individual:
                    evidence_id = evidence_id.removesuffix("/verificar")
                if not ID_PATTERN.fullmatch(evidence_id):
                    self._send_json(400, {"error": "Identificador de evidencia inválido."})
                    return
                self._send_json(200, self.store.verify_evidence(evidence_id) if individual else self.store.get_evidence(evidence_id))
                return
            self._send_json(404, {"error": "Endpoint no encontrado."})
        except (ValueError, OverflowError) as exc:
            self._send_json(400 if isinstance(exc, ValueError) else 413, {"error": str(exc)})
        except CustodyError as exc:
            status = 409 if isinstance(exc, LogIntegrityError) else (
                404 if "No existe la evidencia" in str(exc) else 422
            )
            self._send_json(status, {"error": str(exc)})
        except OSError as exc:
            self._send_json(503, {"error": f"Error de almacenamiento: {exc}"})
        except sqlite3.Error as exc:
            self._send_json(503, {"error": f"Error de SQLite: {exc}"})

    def do_POST(self) -> None:
        if not self._authorized():
            return
        path = unquote(urlsplit(self.path).path)
        try:
            payload = self._read_json(
                MAX_UPLOAD_REQUEST_BYTES if path == "/evidencias" else MAX_REQUEST_BYTES
            )
            request_id = self.headers.get("Idempotency-Key")
            if request_id is not None and not ID_PATTERN.fullmatch(request_id):
                raise ValueError("Idempotency-Key debe ser un UUID válido.")
            if path == "/evidencias":
                base = {"name", "description", "responsible"}
                if "file_base64" in payload:
                    required = base | {"file_base64", "file_name"}
                    allowed = required | {"file_hash"}
                    hint = "file_base64, file_name (y opcional file_hash)"
                else:
                    required = base | {"file_path"}
                    allowed = required | {"file_hash"}
                    hint = "file_path (y opcional file_hash)"
                if not required <= set(payload) <= allowed:
                    raise ValueError(
                        f"Campos obligatorios: {', '.join(sorted(base))} y {hint}. "
                        "Para subir el archivo use file_base64 + file_name."
                    )
                file_hash = payload.get("file_hash")
                if file_hash is not None:
                    file_hash = _required_string(payload, "file_hash", 64)
                file_bytes = None
                file_name = None
                if "file_base64" in payload:
                    encoded = payload["file_base64"]
                    if not isinstance(encoded, str) or not encoded.strip():
                        raise ValueError("'file_base64' es obligatorio y debe ser texto.")
                    file_name = _required_string(payload, "file_name", 255)
                    try:
                        file_bytes = base64.b64decode(encoded, validate=True)
                    except (binascii.Error, ValueError) as exc:
                        raise ValueError(f"'file_base64' no es Base64 válido: {exc}") from exc
                    if len(file_bytes) > MAX_UPLOAD_BYTES:
                        raise OverflowError("El archivo supera el tamaño máximo permitido.")
                args = dict(file_hash=file_hash, file_bytes=file_bytes, file_name=file_name,
                    name=_required_string(payload, "name", 200),
                    description=_required_string(payload, "description", 4000),
                    responsible=_required_string(payload, "responsible", 200))
                if request_id:
                    if file_bytes is None:
                        raise ValueError("Idempotency-Key para registro requiere Base64.")
                    result = self.store.register_upload_once(request_id=request_id, **args)
                else:
                    result = self.store.register_evidence(**args, file_path=_required_string(payload, "file_path", 4096) if file_bytes is None else None)
                self._send_json(201, result)
                return
            if path.startswith("/evidencias/") and path.endswith("/movimientos"):
                evidence_id = path.removeprefix("/evidencias/").removesuffix("/movimientos").strip("/")
                if not ID_PATTERN.fullmatch(evidence_id):
                    self._send_json(400, {"error": "Identificador de evidencia inválido."})
                    return
                allowed = {"operation", "responsible", "description"}
                if set(payload) != allowed:
                    raise ValueError(f"Se requieren exactamente estos campos: {', '.join(sorted(allowed))}.")
                operation = _required_string(payload, "operation", 20).lower()
                if operation not in {"entrega", "recepcion"}:
                    raise ValueError("'operation' debe ser 'entrega' o 'recepcion'.")
                event = self.store.register_movement(
                    evidence_id,
                    operation=operation,
                    responsible=_required_string(payload, "responsible", 200),
                    description=_required_string(payload, "description", 4000),
                    request_id=request_id,
                )
                self._send_json(201, event)
                return
            if path == "/reportes":
                report_path = self.store.create_report()
                self._send_json(201, {"report_file": str(report_path)})
                return
            self._send_json(404, {"error": "Endpoint no encontrado."})
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
        except OverflowError as exc:
            self._send_json(413, {"error": str(exc)})
        except CustodyError as exc:
            status = 409 if isinstance(exc, LogIntegrityError) else (
                404 if "No existe la evidencia" in str(exc) else 422
            )
            self._send_json(status, {"error": str(exc)})
        except OSError as exc:
            self._send_json(503, {"error": f"Error de almacenamiento: {exc}"})
        except sqlite3.Error as exc:
            self._send_json(503, {"error": f"Error de SQLite: {exc}"})

    def log_message(self, format: str, *args: object) -> None:
        print(f"{self.address_string()} - {format % args}", file=sys.stderr)


class BoundedCustodyServer(ThreadingHTTPServer):
    """Bound in-flight requests; excess connections wait in the TCP backlog."""
    request_queue_size = 128
    daemon_threads = False
    block_on_close = True

    def __init__(self, address, handler, max_workers=8):
        self._slots = threading.BoundedSemaphore(max_workers)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        self._slots.acquire()
        try:
            request.settimeout(30)
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def serve(host: str = HOST, port: int = PORT) -> None:
    if not app_config.API_KEY:
        raise CustodyError("CUSTODIA_API_KEY obligatoria para iniciar la API.")
    database_existed = app_config.DATABASE_PATH.exists()
    store = CustodyStore()
    if database_existed:
        store.sync_database()
    else:
        store.recover_database()
    server = BoundedCustodyServer((host, port), CustodyHandler)
    server.store = store  # type: ignore[attr-defined]
    print(f"API HTTP disponible en http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDeteniendo API.")
    finally:
        server.server_close()


def _menu_input(prompt: str, input_fn: Callable[[str], str]) -> str:
    while True:
        value = input_fn(prompt).strip()
        if value:
            return value
        print("El valor no puede quedar vacío.")


def _all_events(store: CustodyStore) -> list[dict]:
    events: list[dict] = []
    offset = 0
    while True:
        page = store.list_events(limit=MAX_PAGE_SIZE, offset=offset)
        events.extend(page)
        if len(page) < MAX_PAGE_SIZE:
            return events
        offset += len(page)


def _registered_evidences(store: CustodyStore) -> list[dict]:
    return [event for event in _all_events(store) if event["operation"] == "registro"]


def _show_evidences(store: CustodyStore, query: str = "") -> None:
    evidences = _registered_evidences(store)
    if query:
        needle = query.casefold()
        evidences = [
            event
            for event in evidences
            if needle
            in " ".join(
                str(event.get(key, ""))
                for key in ("evidence_id", "evidence_name", "evidence_description", "file_path")
            ).casefold()
        ]
    if not evidences:
        print("No se encontraron evidencias.")
        return
    for event in evidences:
        print(
            f"ID: {event['evidence_id']}\n"
            f"  Nombre: {event['evidence_name']}\n"
            f"  Descripción: {event['evidence_description']}"
        )


def _show_history(store: CustodyStore, evidence_id: str) -> None:
    evidence = store.get_evidence(evidence_id)
    print(f"\nEvidencia: {evidence['name']} ({evidence['evidence_id']})")
    print(f"Descripción: {evidence['description']}")
    print(f"Archivo: {evidence['file_path']}")
    print(f"SHA-256 del archivo: {evidence['file_hash']}")
    print("\nHistorial (eventos conservados en orden):")
    for event in evidence["history"]:
        print(
            f"\n[{event['sequence']}] {event['operation']} — {event['timestamp']}\n"
            f"  Responsable: {event['responsible']}\n"
            f"  Descripción: {event['description']}\n"
            f"  Hash anterior: {event['previous_hash']}\n"
            f"  Hash del evento: {event['event_hash']}"
        )


def run_menu(
    store: CustodyStore,
    input_fn: Callable[[str], str] | None = None,
) -> None:
    read_input = input if input_fn is None else input_fn
    print("SISTEMA DE REPRESENTACIÓN DE CADENA DE CUSTODIA FORENSE")
    print("Los eventos registrados se conservan; no se editan ni eliminan.")
    try:
        while True:
            print(
                "\n1. Registrar evidencia\n"
                "2. Listar evidencias\n"
                "3. Buscar evidencia\n"
                "4. Ver detalle e historial\n"
                "5. Registrar entrega o recepción\n"
                "6. Generar reporte de integridad\n"
                "7. Listar reportes\n"
                "8. Verificar integridad\n"
                "0. Salir"
            )
            try:
                choice = read_input("Seleccione una opción: ").strip()
            except EOFError:
                print("\nFin de la entrada. Saliendo del menú.")
                return
            except KeyboardInterrupt:
                print("\nSaliendo del menú.")
                return

            try:
                if choice == "0":
                    print("Saliendo del menú.")
                    return
                if choice == "1":
                    print("Indique la ruta de un archivo existente; el sistema registra su ruta y hash.")
                    result = store.register_evidence(
                        name=_menu_input("Nombre: ", read_input),
                        description=_menu_input("Descripción: ", read_input),
                        file_path=_menu_input("Ruta del archivo: ", read_input),
                        responsible=_menu_input("Responsable: ", read_input),
                    )
                    print(f"Evidencia registrada. ID: {result['evidence_id']}")
                    print(f"SHA-256: {result['file_hash']}")
                elif choice == "2":
                    _show_evidences(store)
                elif choice == "3":
                    _show_evidences(store, _menu_input("Texto o ID para buscar: ", read_input))
                elif choice == "4":
                    _show_history(store, _menu_input("ID de la evidencia: ", read_input))
                elif choice == "5":
                    evidence_id = _menu_input("ID de la evidencia: ", read_input)
                    operation = read_input("Movimiento (1 = entrega, 2 = recepción): ").strip()
                    operations = {"1": "entrega", "2": "recepcion"}
                    if operation not in operations:
                        print("Opción de movimiento inválida.")
                        continue
                    event = store.register_movement(
                        evidence_id,
                        operation=operations[operation],
                        responsible=_menu_input("Responsable: ", read_input),
                        description=_menu_input("Descripción del movimiento: ", read_input),
                    )
                    print(f"Movimiento registrado en el evento {event['sequence']}.")
                elif choice == "6":
                    report_path = store.create_report()
                    print(f"Reporte generado: {report_path}")
                elif choice == "7":
                    reports = sorted(
                        store.reports_dir.glob("*.txt"),
                        key=lambda path: path.stat().st_mtime,
                        reverse=True,
                    )
                    if not reports:
                        print("Todavía no hay reportes.")
                    else:
                        for report in reports:
                            print(f"\n--- {report.name} ---")
                            print(report.read_text(encoding="utf-8"), end="")
                elif choice == "8":
                    result = store.verify()
                    print(json.dumps(result, ensure_ascii=False, indent=2))
                else:
                    print("Opción no válida. Seleccione una opción del menú.")
            except (CustodyError, OSError, sqlite3.Error, ValueError) as exc:
                print(f"No se pudo completar la operación: {exc}")
    except (EOFError, KeyboardInterrupt):
        print("\nSaliendo del menú.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Cadena de custodia forense")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--menu", action="store_true", help="Abre el menú interactivo de terminal.")
    actions.add_argument("--init-checkpoint", action="store_true", help="Adopta explícitamente una cadena histórica consistente.")
    actions.add_argument("--verify", action="store_true", help="Verifica cadena y archivos.")
    actions.add_argument("--recover-db", action="store_true", help="Reconstruye SQLite desde JSONL.")
    actions.add_argument("--report", action="store_true", help="Genera un reporte TXT.")
    actions.add_argument(
        "--repair-incomplete-tail",
        action="store_true",
        help="Elimina explícitamente bytes tras el último LF; requiere copia de seguridad.",
    )
    args = parser.parse_args()
    try:
        if not any((args.menu, args.verify, args.recover_db, args.report, args.repair_incomplete_tail, args.init_checkpoint)):
            serve()
            return 0
        store = CustodyStore()
        if args.init_checkpoint:
            print(f"Checkpoint inicializado: {store.initialize_checkpoint()} eventos.")
            return 0
        if args.menu:
            store.recover_database()
            run_menu(store)
            return 0
        if args.verify:
            result = store.verify()
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["final_result"] == "ÍNTEGRO" else 1
        if args.recover_db:
            print(f"SQLite reconstruido: {store.recover_database()} eventos.")
            return 0
        if args.report:
            print(f"Reporte generado: {store.create_report()}")
            return 0
        if args.repair_incomplete_tail:
            removed = store.repair_incomplete_tail()
            print(f"Bytes incompletos eliminados: {removed}.")
            return 0
    except (CustodyError, OSError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
