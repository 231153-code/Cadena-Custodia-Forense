"""Append-only event log, SQLite projection, and integrity operations."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import sqlite3
import stat
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from config import (
    DATABASE_PATH,
    FILE_HASH_CHUNK_SIZE,
    LOG_PATH,
    REPORTS_DIR,
    UPLOADS_DIR,
)

ZERO_HASH = "0" * 64
EXTERNAL_PREFIX = "externo:"
SAFE_NAME_PATTERN = re.compile(r"[^A-Za-z0-9._-]")
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
EVENT_FIELDS = (
    "sequence",
    "event_id",
    "evidence_id",
    "operation",
    "timestamp",
    "responsible",
    "description",
    "file_hash",
    "evidence_name",
    "evidence_description",
    "file_path",
    "previous_hash",
)
EVENT_COLUMNS = (*EVENT_FIELDS, "event_hash")


class CustodyError(Exception):
    """Expected project-level validation or integrity error."""


class LogIntegrityError(CustodyError):
    """The authoritative JSONL log is malformed or fails verification."""


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"Constante JSON no estándar: {value}")


def _event_hash(event: dict[str, Any]) -> str:
    payload = {key: event[key] for key in EVENT_FIELDS}
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def hash_file(path: str | Path) -> str:
    """Hash a regular file in chunks and detect common concurrent changes."""
    candidate = Path(path).expanduser()
    try:
        resolved = candidate.resolve(strict=True)
        before = resolved.stat()
        if not stat.S_ISREG(before.st_mode):
            raise CustodyError("El archivo de evidencia debe ser un archivo regular.")
        digest = hashlib.sha256()
        with resolved.open("rb") as source:
            while block := source.read(FILE_HASH_CHUNK_SIZE):
                digest.update(block)
        after = resolved.stat()
    except (OSError, RuntimeError) as exc:
        raise CustodyError(f"No se pudo leer el archivo de evidencia: {exc}") from exc

    if (
        before.st_ino != after.st_ino
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
    ):
        raise CustodyError("El archivo cambió mientras se calculaba su hash.")
    return digest.hexdigest()


class CustodyStore:
    """JSONL is authoritative; SQLite is a rebuildable query projection."""

    def __init__(
        self,
        log_path: str | Path = LOG_PATH,
        database_path: str | Path = DATABASE_PATH,
        reports_dir: str | Path = REPORTS_DIR,
        uploads_dir: str | Path | None = None,
    ) -> None:
        self.log_path = Path(log_path)
        self.database_path = Path(database_path)
        self.checkpoint_path = self.log_path.with_name(self.log_path.name + ".checkpoint")
        self.reports_dir = Path(reports_dir)
        if uploads_dir is None:
            uploads_dir = (
                UPLOADS_DIR if self.reports_dir == Path(REPORTS_DIR) else self.reports_dir.parent / "uploads"
            )
        self.uploads_dir = Path(uploads_dir)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        # O_APPEND is always used for the authoritative log. Do not truncate it.
        fd = os.open(
            self.log_path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT,
            0o640,
        )
        os.close(fd)
        self._initialize_database()
        with self._log_lock(exclusive=True):
            if not self.checkpoint_path.exists() and not self._read_log_unlocked() and self._database_matches([]):
                self._write_checkpoint([])

    @contextmanager
    def _log_lock(self, exclusive: bool) -> Iterator[int]:
        fd = os.open(self.log_path, os.O_WRONLY | os.O_APPEND)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
            yield fd
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _read_log_unlocked(self) -> bytes:
        fd = os.open(self.log_path, os.O_RDONLY)
        try:
            chunks: list[bytes] = []
            while chunk := os.read(fd, 1024 * 1024):
                chunks.append(chunk)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def _initialize_database(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    sequence INTEGER PRIMARY KEY,
                    event_id TEXT NOT NULL UNIQUE,
                    evidence_id TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    responsible TEXT NOT NULL,
                    description TEXT NOT NULL,
                    file_hash TEXT,
                    evidence_name TEXT,
                    evidence_description TEXT,
                    file_path TEXT,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE,
                    event_json TEXT NOT NULL
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_evidence "
                "ON events(evidence_id, sequence)"
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.database_path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _decode_and_verify(raw: bytes) -> tuple[list[dict[str, Any]], list[str]]:
        events: list[dict[str, Any]] = []
        errors: list[str] = []
        if not raw:
            return events, errors
        lines = raw.splitlines(keepends=True)
        previous_hash = ZERO_HASH
        expected_sequence = 1
        for line_number, raw_line in enumerate(lines, start=1):
            if not raw_line.endswith(b"\n"):
                errors.append(f"Línea {line_number}: registro final incompleto (sin LF).")
            content = raw_line[:-1] if raw_line.endswith(b"\n") else raw_line
            try:
                event = json.loads(
                    content.decode("utf-8"),
                    parse_constant=_reject_json_constant,
                )
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                errors.append(f"Línea {line_number}: JSON inválido ({exc}).")
                continue
            if not isinstance(event, dict) or set(event) != set(EVENT_COLUMNS):
                errors.append(f"Línea {line_number}: estructura de evento inválida.")
                continue
            text_fields = (
                "event_id",
                "evidence_id",
                "operation",
                "timestamp",
                "responsible",
                "description",
                "previous_hash",
                "event_hash",
            )
            if (
                isinstance(event.get("sequence"), bool)
                or not isinstance(event.get("sequence"), int)
                or any(not isinstance(event.get(key), str) for key in text_fields)
                or any(
                    event.get(key) is not None and not isinstance(event.get(key), str)
                    for key in ("file_hash", "evidence_name", "evidence_description", "file_path")
                )
                or event.get("operation") not in {"registro", "entrega", "recepcion"}
            ):
                errors.append(f"Línea {line_number}: tipos o valores de campos inválidos.")
            try:
                for value in event.values():
                    if isinstance(value, str):
                        value.encode("utf-8")
            except UnicodeEncodeError:
                errors.append(f"Línea {line_number}: contiene texto Unicode inválido.")
                continue
            if _canonical_json(event) != content:
                errors.append(f"Línea {line_number}: serialización no canónica.")
            if event.get("sequence") != expected_sequence:
                errors.append(
                    f"Línea {line_number}: secuencia esperada {expected_sequence}, "
                    f"recibida {event.get('sequence')!r}."
                )
            if event.get("previous_hash") != previous_hash:
                errors.append(f"Línea {line_number}: hash anterior no coincide.")
            if not isinstance(event.get("event_hash"), str) or (
                event["event_hash"] != _event_hash(event)
            ):
                errors.append(f"Línea {line_number}: hash del evento no coincide.")
            events.append(event)
            previous_hash = event.get("event_hash", "")
            expected_sequence += 1
        return events, errors

    def _validated_log_locked(self) -> tuple[list[dict[str, Any]], bytes]:
        raw = self._read_log_unlocked()
        events, errors = self._decode_and_verify(raw)
        checkpoint_error = self._checkpoint_error(events)
        if checkpoint_error:
            errors.append(checkpoint_error)
        if errors:
            raise LogIntegrityError("; ".join(errors))
        return events, raw

    def _checkpoint_value(self, events):
        return {"count": len(events), "last_hash": events[-1]["event_hash"] if events else ZERO_HASH}

    def _write_checkpoint(self, events):
        # Independent of SQLite; atomic replacement and durable directory entry.
        target = self.checkpoint_path
        temp = target.with_name(target.name + "." + uuid.uuid4().hex + ".tmp")
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(_canonical_json(self._checkpoint_value(events)) + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, target)
            fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temp.unlink(missing_ok=True)

    def _checkpoint_error(self, events):
        try:
            saved = json.loads(self.checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return "Checkpoint ausente o inválido; requiere revisión autorizada."
        if saved != self._checkpoint_value(events):
            return "Checkpoint no coincide con la cantidad de eventos o último hash."
        return None

    def initialize_checkpoint(self):
        """Explicit adoption of a legacy chain, never overwrite a checkpoint."""
        with self._log_lock(exclusive=True):
            if self.checkpoint_path.exists():
                raise LogIntegrityError("El checkpoint ya existe; no se reemplaza.")
            events, errors = self._decode_and_verify(self._read_log_unlocked())
            if errors or not self._database_matches(events):
                raise LogIntegrityError("No se puede adoptar una cadena inconsistente.")
            self._write_checkpoint(events)
        return len(events)

    def _database_matches(self, events: list[dict[str, Any]], raw: bytes | None = None) -> bool:
        # Compare every column and canonical JSON; never trust a cached projection.
        # raw is supplied only after successful complete log validation.
        canonical = iter(raw.splitlines()) if raw is not None else None
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT " + ", ".join((*EVENT_COLUMNS, "event_json")) + " FROM events ORDER BY sequence"
            )
            for event in events:
                row = rows.fetchone()
                if row is None or any(row[key] != event[key] for key in EVENT_COLUMNS):
                    return False
                expected = next(canonical).decode("utf-8") if canonical is not None else _canonical_json(event).decode("utf-8")
                if row["event_json"] != expected:
                    return False
            return rows.fetchone() is None

    def _replace_database(self, events: list[dict[str, Any]]) -> None:
        with self._connect() as connection:
            connection.execute("DELETE FROM events")
            connection.executemany(
                """
                INSERT INTO events (
                    sequence, event_id, evidence_id, operation, timestamp,
                    responsible, description, file_hash, evidence_name,
                    evidence_description, file_path, previous_hash, event_hash,
                    event_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        event["sequence"],
                        event["event_id"],
                        event["evidence_id"],
                        event["operation"],
                        event["timestamp"],
                        event["responsible"],
                        event["description"],
                        event["file_hash"],
                        event["evidence_name"],
                        event["evidence_description"],
                        event["file_path"],
                        event["previous_hash"],
                        event["event_hash"],
                        _canonical_json(event).decode("utf-8"),
                    )
                    for event in events
                ],
            )

    def recover_database(self) -> int:
        """Rebuild SQLite only from a fully valid log; never discard log data."""
        with self._log_lock(exclusive=True):
            events, _ = self._validated_log_locked()
            self._initialize_database()
            self._replace_database(events)
        return len(events)

    def sync_database(self) -> None:
        with self._log_lock(exclusive=False):
            events, raw = self._validated_log_locked()
            if not self._database_matches(events, raw):
                raise LogIntegrityError("SQLite no coincide con el log; requiere recuperación explícita.")

    def _append_event(
        self,
        *,
        evidence_id: str,
        operation: str,
        responsible: str,
        description: str,
        file_hash: str | None = None,
        evidence_name: str | None = None,
        evidence_description: str | None = None,
        file_path: str | None = None,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        with self._log_lock(exclusive=True) as fd:
            events, raw = self._validated_log_locked()
            if not self._database_matches(events, raw):
                raise LogIntegrityError("SQLite no coincide con el log; requiere recuperación explícita.")
            if request_id:
                for previous in events:
                    if previous["event_id"] == request_id:
                        if any(previous[k] != v for k, v in {
                            "evidence_id": evidence_id, "operation": operation,
                            "responsible": responsible, "description": description,
                            "file_hash": file_hash, "evidence_name": evidence_name,
                            "evidence_description": evidence_description, "file_path": file_path,
                        }.items()):
                            raise LogIntegrityError("Clave de idempotencia reutilizada con otros datos.")
                        return previous
            event: dict[str, Any] = {
                "sequence": len(events) + 1,
                "event_id": request_id or str(uuid.uuid4()),
                "evidence_id": evidence_id,
                "operation": operation,
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                "responsible": responsible,
                "description": description,
                "file_hash": file_hash,
                "evidence_name": evidence_name,
                "evidence_description": evidence_description,
                "file_path": file_path,
                "previous_hash": events[-1]["event_hash"] if events else ZERO_HASH,
            }
            event["event_hash"] = _event_hash(event)
            data = _canonical_json(event) + b"\n"
            written = 0
            while written < len(data):
                count = os.write(fd, data[written:])
                if count <= 0:
                    raise OSError("No se pudo completar la escritura del evento.")
                written += count
            os.fsync(fd)
            self._write_checkpoint([*events, event])
            # Keep the log lock through the projection update to preserve ordering.
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT INTO events (
                        sequence, event_id, evidence_id, operation, timestamp,
                        responsible, description, file_hash, evidence_name,
                        evidence_description, file_path, previous_hash, event_hash,
                        event_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event["sequence"],
                        event["event_id"],
                        event["evidence_id"],
                        event["operation"],
                        event["timestamp"],
                        event["responsible"],
                        event["description"],
                        event["file_hash"],
                        event["evidence_name"],
                        event["evidence_description"],
                        event["file_path"],
                        event["previous_hash"],
                        event["event_hash"],
                        _canonical_json(event).decode("utf-8"),
                    ),
                )
            return event

    @staticmethod
    def _safe_file_name(file_name: str) -> str:
        base = SAFE_NAME_PATTERN.sub("_", Path(file_name.replace("\\", "/")).name).strip("._")
        return base[:100] or "archivo"

    def _store_uploaded_file(self, evidence_id: str, file_name: str, content: bytes) -> Path:
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        directory = self.uploads_dir / evidence_id
        directory.mkdir(mode=0o700)
        target = directory / self._safe_file_name(file_name)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
        try:
            view = memoryview(content)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("No se pudo completar la escritura del archivo.")
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        return target.resolve(strict=True)

    def register_upload_once(self, *, request_id: str, name: str, description: str,
                             responsible: str, file_bytes: bytes, file_name: str,
                             file_hash: str | None = None) -> dict[str, Any]:
        """Retry a Base64 registration without creating a second event."""
        if not file_bytes:
            raise ValueError("El archivo recibido está vacío.")
        digest = hashlib.sha256(file_bytes).hexdigest()
        if file_hash is not None and file_hash.lower() != digest:
            raise CustodyError("El hash enviado no coincide con el archivo recibido.")
        evidence_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "custodia:upload:" + request_id))
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.uploads_dir / ".registro.lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with self._log_lock(exclusive=False):
                events, _ = self._validated_log_locked()
                previous = next((e for e in events if e["event_id"] == request_id), None)
            if previous:
                if (previous["operation"], previous["evidence_id"], previous["file_hash"], previous["evidence_name"], previous["evidence_description"], previous["responsible"]) != ("registro", evidence_id, digest, name, description, responsible):
                    raise LogIntegrityError("Clave de idempotencia reutilizada con otros datos.")
                return self.get_evidence(evidence_id) | {"registered_event": previous}
            target = self.uploads_dir / evidence_id / self._safe_file_name(file_name)
            if target.exists():
                if hash_file(target) != digest:
                    raise LogIntegrityError("Archivo pendiente no coincide con el hash original.")
                saved = target.resolve(strict=True)
            else:
                saved = self._store_uploaded_file(evidence_id, file_name, file_bytes)
            event = self._append_event(evidence_id=evidence_id, operation="registro", responsible=responsible,
                description="Registro inicial de evidencia.", file_hash=digest, evidence_name=name,
                evidence_description=description, file_path=str(saved), request_id=request_id)
            return self._registration_result(event)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def register_evidence(
        self,
        *,
        name: str,
        description: str,
        responsible: str,
        file_path: str | None = None,
        file_hash: str | None = None,
        file_bytes: bytes | None = None,
        file_name: str | None = None,
    ) -> dict[str, Any]:
        """Registra una evidencia. Tres modos:

        - file_bytes (+ file_name): el cliente sube el archivo; el servidor lo guarda y
          calcula el hash. Si también viene file_hash, debe coincidir.
        - file_path + file_hash: hash calculado por el cliente (archivo remoto).
        - file_path: el servidor lee un archivo de su propio disco.
        """
        evidence_id = str(uuid.uuid4())
        saved: Path | None = None
        declared = None
        if file_hash is not None:
            declared = file_hash.strip().lower()
            if not SHA256_PATTERN.fullmatch(declared):
                raise ValueError("'file_hash' debe ser un SHA-256 de 64 caracteres hexadecimales.")
        if file_bytes is not None:
            if not file_bytes:
                raise ValueError("El archivo recibido está vacío.")
            digest = hashlib.sha256(file_bytes).hexdigest()
            if declared is not None and declared != digest:
                raise CustodyError(
                    "El 'file_hash' enviado no coincide con el SHA-256 del archivo recibido."
                )
            try:
                saved = self._store_uploaded_file(evidence_id, file_name or "archivo", file_bytes)
            except OSError as exc:
                raise CustodyError(f"No se pudo guardar el archivo recibido: {exc}") from exc
            stored_path = str(saved)
        elif declared is not None:
            if not file_path:
                raise ValueError("'file_path' es obligatorio junto con 'file_hash'.")
            digest = declared
            stored_path = EXTERNAL_PREFIX + file_path
        else:
            if not file_path:
                raise ValueError("Se requiere 'file_base64', 'file_hash' o 'file_path'.")
            try:
                resolved_path = Path(file_path).expanduser().resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                raise CustodyError(f"No se pudo resolver el archivo de evidencia: {exc}") from exc
            digest = hash_file(resolved_path)
            stored_path = str(resolved_path)
        try:
            event = self._append_event(
                evidence_id=evidence_id,
                operation="registro",
                responsible=responsible,
                description="Registro inicial de evidencia.",
                file_hash=digest,
                evidence_name=name,
                evidence_description=description,
                file_path=stored_path,
            )
        except BaseException:
            # Preserve a possibly committed upload for manual reconciliation.
            raise
        return self._registration_result(event)

    @staticmethod
    def _registration_result(event: dict[str, Any]) -> dict[str, Any]:
        # Snapshot at the registration commit; no second full scan required.
        return {"evidence_id": event["evidence_id"], "name": event["evidence_name"],
                "description": event["evidence_description"], "file_path": event["file_path"],
                "file_hash": event["file_hash"], "history": [event], "registered_event": event}

    def register_movement(
        self,
        evidence_id: str,
        *,
        operation: str,
        responsible: str,
        description: str,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        self.sync_database()
        with self._connect() as connection:
            exists = connection.execute(
                "SELECT 1 FROM events WHERE evidence_id = ? AND operation = 'registro'",
                (evidence_id,),
            ).fetchone()
        if not exists:
            raise CustodyError("No existe la evidencia indicada.")
        return self._append_event(
            evidence_id=evidence_id,
            operation=operation,
            responsible=responsible,
            description=description,
            request_id=request_id,
        )

    def get_evidence(self, evidence_id: str) -> dict[str, Any]:
        self.sync_database()
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT event_json FROM events WHERE evidence_id = ? ORDER BY sequence",
                (evidence_id,),
            ).fetchall()
        if not rows:
            raise CustodyError("No existe la evidencia indicada.")
        history = [json.loads(row["event_json"]) for row in rows]
        first = history[0]
        return {
            "evidence_id": evidence_id,
            "name": first["evidence_name"],
            "description": first["evidence_description"],
            "file_path": first["file_path"],
            "file_hash": first["file_hash"],
            "history": history,
        }

    def verify_evidence(self, evidence_id: str) -> dict[str, Any]:
        evidence = self.get_evidence(evidence_id)
        path = evidence["file_path"]
        expected = evidence["file_hash"]
        actual = None
        if isinstance(path, str) and not path.startswith(EXTERNAL_PREFIX):
            try:
                actual = hash_file(path)
            except CustodyError:
                pass
        return {"evidence_id": evidence_id, "file_hash": expected,
                "actual_hash": actual, "file_integrity": actual == expected,
                "name": evidence["name"], "description": evidence["description"]}

    def list_events(self, limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
        self.sync_database()
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT event_json FROM events ORDER BY sequence LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return [json.loads(row["event_json"]) for row in rows]

    def verify(self) -> dict[str, Any]:
        with self._log_lock(exclusive=False):
            raw = self._read_log_unlocked()
            events, errors = self._decode_and_verify(raw)
            checkpoint_error = self._checkpoint_error(events)
            if checkpoint_error:
                errors.append(checkpoint_error)
            try:
                database_consistent = self._database_matches(events)
            except sqlite3.Error as exc:
                database_consistent = False
                errors.append(f"No se pudo consultar SQLite: {exc}")
        chain_errors = list(errors)
        evidence_events = [event for event in events if event.get("operation") == "registro"]
        evidence_ids = {event.get("evidence_id") for event in evidence_events}
        movements = [event for event in events if event.get("operation") in {"entrega", "recepcion"}]
        external_count = 0
        for event in evidence_events:
            path = event.get("file_path")
            expected = event.get("file_hash")
            if isinstance(path, str) and path.startswith(EXTERNAL_PREFIX):
                external_count += 1  # hash declarado por el cliente; el archivo no está aquí
                continue
            if not isinstance(path, str) or not isinstance(expected, str):
                errors.append(f"Evento {event.get('event_id')}: falta ruta o hash de archivo.")
                continue
            try:
                actual = hash_file(path)
            except CustodyError as exc:
                errors.append(f"Archivo de evidencia {event.get('evidence_id')}: {exc}")
                continue
            if actual != expected:
                errors.append(
                    f"Archivo de evidencia {event.get('evidence_id')}: "
                    f"hash esperado {expected}, obtenido {actual}."
                )
        if not database_consistent:
            errors.append("La proyección SQLite no coincide con el registro JSONL.")
        return {
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "evidence_count": len(evidence_ids),
            "movement_count": len(movements),
            "external_hash_count": external_count,
            "event_count": len(events),
            "chain_integrity": not chain_errors,
            "checkpoint_integrity": checkpoint_error is None,
            "file_integrity": not any("archivo de evidencia" in e.lower() for e in errors),
            "database_consistent": database_consistent,
            "alterations_detected": errors,
            "final_result": "ÍNTEGRO" if not errors else "ALTERACIONES O INCONSISTENCIAS DETECTADAS",
        }

    def create_report(self) -> Path:
        result = self.verify()
        timestamp = datetime.now(timezone.utc)
        report_path = self.reports_dir / f"integridad_{timestamp.strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}.txt"
        lines = [
            "REPORTE DE INTEGRIDAD - CADENA DE CUSTODIA FORENSE",
            f"Fecha y hora UTC: {result['checked_at']}",
            f"Cantidad de evidencias: {result['evidence_count']}",
            f"Cantidad de movimientos: {result['movement_count']}",
            f"Cantidad de eventos: {result['event_count']}",
            f"Integridad de cadena: {'CORRECTA' if result['chain_integrity'] else 'FALLIDA'}",
            f"Integridad de checkpoint: {'CORRECTA' if result['checkpoint_integrity'] else 'FALLIDA'}",
            f"Integridad de archivos: {'CORRECTA' if result['file_integrity'] else 'FALLIDA'}",
            f"Consistencia SQLite: {'CORRECTA' if result['database_consistent'] else 'FALLIDA'}",
            "Alteraciones o inconsistencias detectadas:",
        ]
        if result["alterations_detected"]:
            lines.extend(f"- {item}" for item in result["alterations_detected"])
        else:
            lines.append("- Ninguna.")
        lines.append(f"Resultado final: {result['final_result']}")
        with report_path.open("x", encoding="utf-8") as report:
            report.write("\n".join(lines) + "\n")
            report.flush()
            os.fsync(report.fileno())
        return report_path

    def repair_incomplete_tail(self) -> int:
        """Explicitly remove only bytes after the last LF; caller must back up first."""
        with self._log_lock(exclusive=True) as fd:
            raw = self._read_log_unlocked()
            if not raw or raw.endswith(b"\n"):
                return 0
            valid_prefix = raw.rfind(b"\n") + 1
            prefix_events, errors = self._decode_and_verify(raw[:valid_prefix])
            if errors:
                raise LogIntegrityError(
                    "El prefijo anterior al registro incompleto también es inválido: "
                    + "; ".join(errors)
                )
            if self._checkpoint_error(prefix_events):
                raise LogIntegrityError("El prefijo no coincide con el checkpoint; no se puede reparar automáticamente.")
            os.ftruncate(fd, valid_prefix)
            os.fsync(fd)
        self.recover_database()
        return len(raw) - valid_prefix
