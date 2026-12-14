import base64
import hashlib
import json
import multiprocessing
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import config as app_config
from app import BoundedCustodyServer, CustodyHandler, run_menu
from database import CustodyError, CustodyStore


def _concurrent_movement(paths: tuple[str, str, str], evidence_id: str, index: int) -> None:
    log_path, database_path, reports_path = paths
    store = CustodyStore(log_path, database_path, reports_path)
    store.register_movement(
        evidence_id,
        operation="entrega" if index % 2 == 0 else "recepcion",
        responsible=f"Operador de prueba {index}",
        description=f"Movimiento concurrente ficticio {index}",
    )


class CustodyStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.log = self.root / "logs" / "cadena.log"
        self.database = self.root / "data" / "custodia.db"
        self.reports = self.root / "reports"
        self.source = self.root / "evidencia-ficticia.bin"
        self.source.write_bytes(b"contenido ficticio para prueba forense\n")
        self.store = CustodyStore(self.log, self.database, self.reports)
        self.evidence = self.store.register_evidence(
            name="Imagen de prueba",
            description="Archivo ficticio utilizado exclusivamente en pruebas.",
            file_path=str(self.source),
            responsible="Analista de prueba",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_hash_registration_history_and_verification(self) -> None:
        expected = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.assertEqual(self.evidence["file_hash"], expected)
        self.store.register_movement(
            self.evidence["evidence_id"],
            operation="entrega",
            responsible="Custodio A",
            description="Entrega ficticia para análisis.",
        )
        self.store.register_movement(
            self.evidence["evidence_id"],
            operation="recepcion",
            responsible="Custodio B",
            description="Recepción ficticia al finalizar análisis.",
        )
        result = self.store.get_evidence(self.evidence["evidence_id"])
        self.assertEqual(len(result["history"]), 3)
        self.assertEqual(self.store.verify()["final_result"], "ÍNTEGRO")

    def test_projection_column_tampering(self):
        with self.store._connect() as db:
            db.execute("UPDATE events SET responsible='alterado' WHERE sequence=1")
        self.assertFalse(self.store.verify()["database_consistent"])
        with self.assertRaises(CustodyError):
            self.store.get_evidence(self.evidence["evidence_id"])
        self.store.recover_database()
        self.assertTrue(self.store.verify()["database_consistent"])

    def test_checkpoint_detects_truncation_even_without_database(self):
        self.log.write_bytes(b"")
        self.database.unlink()
        self.assertFalse(self.store.verify()["checkpoint_integrity"])
        with self.assertRaises(CustodyError):
            self.store.recover_database()

    def test_legacy_checkpoint_requires_explicit_adoption(self):
        self.store.checkpoint_path.unlink()
        self.assertFalse(self.store.verify()["checkpoint_integrity"])
        self.assertEqual(self.store.initialize_checkpoint(), 1)
        self.assertEqual(self.store.verify()["final_result"], "ÍNTEGRO")
        with self.assertRaises(CustodyError):
            self.store.initialize_checkpoint()

    def test_log_tampering_is_detected(self) -> None:
        raw = self.log.read_bytes()
        self.log.write_bytes(raw.replace(b"Analista de prueba", b"Analista alterado"))
        result = self.store.verify()
        self.assertNotEqual(result["final_result"], "ÍNTEGRO")
        self.assertTrue(any("hash" in error.lower() for error in result["alterations_detected"]))

    def test_deletion_reordering_and_file_changes_are_detected(self) -> None:
        evidence_id = self.evidence["evidence_id"]
        self.store.register_movement(
            evidence_id,
            operation="entrega",
            responsible="Custodio A",
            description="Primer movimiento ficticio.",
        )
        self.store.register_movement(
            evidence_id,
            operation="recepcion",
            responsible="Custodio B",
            description="Segundo movimiento ficticio.",
        )
        original = self.log.read_bytes()
        lines = original.splitlines(keepends=True)
        self.log.write_bytes(lines[0] + lines[2])
        self.assertNotEqual(self.store.verify()["final_result"], "ÍNTEGRO")
        self.log.write_bytes(lines[0] + lines[2] + lines[1])
        self.assertNotEqual(self.store.verify()["final_result"], "ÍNTEGRO")
        self.log.write_bytes(original)
        self.source.write_bytes(b"contenido alterado\n")
        result = self.store.verify()
        self.assertFalse(result["file_integrity"])
        self.assertTrue(any("hash esperado" in error for error in result["alterations_detected"]))

    def test_database_rebuild_and_text_report(self) -> None:
        self.database.unlink()
        self.store.recover_database()
        self.assertEqual(len(self.store.list_events()), 1)
        report = self.store.create_report()
        report_text = report.read_text(encoding="utf-8")
        self.assertIn("Cantidad de evidencias: 1", report_text)
        self.assertIn("Resultado final: ÍNTEGRO", report_text)

    def test_incomplete_tail_is_explicitly_repaired(self) -> None:
        with self.log.open("ab") as log_file:
            log_file.write(b'{"incompleto":')
        with self.assertRaises(CustodyError):
            self.store.recover_database()
        removed = self.store.repair_incomplete_tail()
        self.assertGreater(removed, 0)
        self.assertEqual(self.store.verify()["final_result"], "ÍNTEGRO")

    def test_o_append_flock_and_fsync_with_concurrent_writers(self) -> None:
        paths = (str(self.log), str(self.database), str(self.reports))
        context = multiprocessing.get_context("fork")
        processes = [
            context.Process(
                target=_concurrent_movement,
                args=(paths, self.evidence["evidence_id"], index),
            )
            for index in range(4)
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=20)
            self.assertFalse(process.is_alive(), "El escritor concurrente excedió el timeout.")
            self.assertEqual(process.exitcode, 0)
        raw = self.log.read_bytes()
        self.assertTrue(raw.endswith(b"\n"))
        self.assertEqual(len(raw.splitlines()), 5)
        self.assertTrue(all(line.endswith(b"\n") for line in raw.splitlines(keepends=True)))
        self.assertEqual(self.store.verify()["final_result"], "ÍNTEGRO")

    def test_checkpoint_failure_preserves_log_and_blocks_next_write(self):
        with mock.patch.object(self.store, "_write_checkpoint", side_effect=OSError("fallo simulado")):
            with self.assertRaises(OSError):
                self.store.register_movement(self.evidence["evidence_id"], operation="entrega", responsible="Prueba", description="Fallo")
        self.assertEqual(len(self.log.read_bytes().splitlines()), 2)
        self.assertFalse(self.store.verify()["checkpoint_integrity"])
        with self.assertRaises(CustodyError):
            self.store.recover_database()
        with self.assertRaises(CustodyError):
            self.store.register_movement(self.evidence["evidence_id"], operation="recepcion", responsible="Prueba", description="Bloqueado")
        self.assertEqual(len(self.log.read_bytes().splitlines()), 2)

    def test_each_event_requests_fsync(self) -> None:
        with mock.patch("database.os.fsync", wraps=os.fsync) as sync:
            self.store.register_movement(
                self.evidence["evidence_id"],
                operation="entrega",
                responsible="Custodio de prueba",
                description="Comprobación de sincronización.",
            )
        self.assertGreaterEqual(sync.call_count, 3)  # log, checkpoint, directorio

    def test_terminal_menu_adds_movement_without_replacing_history(self) -> None:
        answers = iter(
            [
                "5",
                self.evidence["evidence_id"],
                "1",
                "Custodio desde menú",
                "Entrega registrada desde el menú interactivo.",
                "0",
            ]
        )
        with mock.patch("builtins.print"):
            run_menu(self.store, input_fn=lambda _prompt: next(answers))

        updated = self.store.get_evidence(self.evidence["evidence_id"])
        self.assertEqual(len(updated["history"]), 2)
        self.assertEqual(updated["history"][0]["operation"], "registro")
        self.assertEqual(updated["history"][1]["operation"], "entrega")


class ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.source = root / "muestra.txt"
        self.source.write_text("dato ficticio\n", encoding="utf-8")
        self.store = CustodyStore(root / "logs" / "cadena.log", root / "data" / "db.sqlite", root / "reports")
        self.server = BoundedCustodyServer(("127.0.0.1", 0), CustodyHandler)
        self.server.store = self.store
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temporary.cleanup()

    def _request(self, method: str, path: str, payload: dict | None = None):
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        request = urllib.request.Request(
            self.base + path,
            data=body,
            method=method,
            headers={"Content-Type": "application/json"} if body is not None else {},
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            status = error.code
            payload = json.loads(error.read())
            error.close()
            return status, payload

    def test_bounded_server_concurrent_uploads(self):
        from concurrent.futures import ThreadPoolExecutor
        def upload(i):
            return self._request("POST", "/evidencias", {"name": f"ficticio-{i}", "description": "prueba", "responsible": "prueba", "file_name": f"{i}.txt", "file_base64": base64.b64encode(str(i).encode()).decode()})[0]
        self.assertEqual(self.server.request_queue_size, 128)
        with ThreadPoolExecutor(max_workers=20) as pool:
            self.assertEqual(list(pool.map(upload, range(50))), [201]*50)
        result = self.store.verify()
        self.assertEqual(result["event_count"], 50)
        self.assertEqual(result["final_result"], "ÍNTEGRO")

    def test_api_register_with_client_hash_from_remote_system(self) -> None:
        remote_hash = "a" * 64
        status, created = self._request(
            "POST",
            "/evidencias",
            {
                "name": "Documento del Centro",
                "description": "Hash calculado por el backend remoto",
                "file_path": "uploads/acta-045.pdf",
                "file_hash": remote_hash,
                "responsible": "Centro de Conciliacion",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(created["file_hash"], remote_hash)
        self.assertEqual(created["file_path"], "externo:uploads/acta-045.pdf")
        status, verification = self._request("GET", "/verificar")
        self.assertEqual(status, 200)
        self.assertEqual(verification["final_result"], "ÍNTEGRO")
        self.assertEqual(verification["external_hash_count"], 1)
        status, bad = self._request(
            "POST",
            "/evidencias",
            {
                "name": "Hash malo",
                "description": "x",
                "file_path": "uploads/a.pdf",
                "file_hash": "zzz",
                "responsible": "Centro",
            },
        )
        self.assertEqual(status, 400)

    def test_api_upload_file_in_post_and_server_side_hash(self) -> None:
        content = b"Contenido del acta de conciliacion 045"
        expected = hashlib.sha256(content).hexdigest()
        body = {
            "name": "Acta subida",
            "description": "Archivo enviado en el POST",
            "file_name": "../acta 045.pdf",
            "file_base64": base64.b64encode(content).decode("ascii"),
            "file_hash": expected,
            "responsible": "Centro de Conciliacion",
        }
        status, created = self._request("POST", "/evidencias", body)
        self.assertEqual(status, 201)
        self.assertEqual(created["file_hash"], expected)
        saved = Path(created["file_path"])
        self.assertTrue(saved.is_file())
        self.assertEqual(saved.read_bytes(), content)
        self.assertEqual(saved.name, "acta_045.pdf")  # nombre saneado, sin path traversal
        status, verification = self._request("GET", "/verificar")
        self.assertEqual(verification["final_result"], "ÍNTEGRO")
        self.assertEqual(verification["external_hash_count"], 0)

        # Alterar el archivo guardado debe ser detectado por la verificación.
        saved.chmod(0o644)
        saved.write_bytes(content + b" alterado")
        status, verification = self._request("GET", "/verificar")
        self.assertNotEqual(verification["final_result"], "ÍNTEGRO")

    def test_individual_verification_and_idempotent_retry(self) -> None:
        import uuid
        content = b"Acta de prueba"
        body = {"name":"Acta", "description":"Prueba", "responsible":"Director",
                "file_name":"acta.pdf", "file_base64":base64.b64encode(content).decode()}
        key = str(uuid.uuid4())
        def post(path, payload, request_id):
            request = urllib.request.Request(self.base+path, data=json.dumps(payload).encode(), method="POST",
                headers={"Content-Type":"application/json", "Idempotency-Key":request_id})
            with urllib.request.urlopen(request, timeout=5) as response:
                return json.loads(response.read())
        first = post("/evidencias",body,key)
        second = post("/evidencias",body,key)
        self.assertEqual(first["evidence_id"],second["evidence_id"])
        route = "/evidencias/"+first["evidence_id"]
        mov = {"operation":"entrega","responsible":"Director","description":"Asignación"}
        move_key = str(uuid.uuid4())
        self.assertEqual(post(route+"/movimientos",mov,move_key),post(route+"/movimientos",mov,move_key))
        self.assertEqual(len(self._request("GET",route)[1]["history"]),2)
        self.assertTrue(self._request("GET",route+"/verificar")[1]["file_integrity"])
        saved=Path(first["file_path"]); saved.chmod(0o644); saved.write_bytes(b"Alterado")
        self.assertFalse(self._request("GET",route+"/verificar")[1]["file_integrity"])

    def test_api_upload_rejects_bad_hash_bad_base64_and_oversize(self) -> None:
        content = b"documento"
        base = {
            "name": "Prueba",
            "description": "x",
            "file_name": "a.txt",
            "file_base64": base64.b64encode(content).decode("ascii"),
            "responsible": "Centro",
        }
        status, _ = self._request("POST", "/evidencias", base | {"file_hash": "b" * 64})
        self.assertEqual(status, 422)  # el hash declarado no coincide con el archivo
        status, _ = self._request("POST", "/evidencias", base | {"file_base64": "###no-base64###"})
        self.assertEqual(status, 400)
        status, _ = self._request("POST", "/evidencias", base | {"file_path": "x"})
        self.assertEqual(status, 400)  # no se puede mezclar file_base64 con file_path
        no_name = {k: v for k, v in base.items() if k != "file_name"}
        status, _ = self._request("POST", "/evidencias", no_name)
        self.assertEqual(status, 400)
        big = base | {"file_base64": base64.b64encode(b"x" * (app_config.MAX_UPLOAD_BYTES + 1)).decode("ascii")}
        status, _ = self._request("POST", "/evidencias", big)
        self.assertEqual(status, 413)
        status, state = self._request("GET", "/cadena?limit=10&offset=0")
        self.assertEqual(len(state["events"]), 0)  # ningún intento fallido dejó eventos

    def test_api_requires_api_key_when_configured(self) -> None:
        with mock.patch.object(app_config, "API_KEY", "clave-de-prueba"):
            status, body = self._request("GET", "/estado")
            self.assertEqual(status, 401)
            req = urllib.request.Request(
                self.base + "/estado", headers={"X-API-Key": "incorrecta"}
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            req = urllib.request.Request(
                self.base + "/estado", headers={"X-API-Key": "clave-de-prueba"}
            )
            with urllib.request.urlopen(req, timeout=5) as response:
                self.assertEqual(response.status, 200)

    def test_api_register_query_report_and_validation(self) -> None:
        status, created = self._request(
            "POST",
            "/evidencias",
            {
                "name": "Evidencia ficticia",
                "description": "Alta API de prueba",
                "file_path": str(self.source),
                "responsible": "Operador API",
            },
        )
        self.assertEqual(status, 201)
        evidence_id = created["evidence_id"]
        status, movement = self._request(
            "POST",
            f"/evidencias/{evidence_id}/movimientos",
            {
                "operation": "entrega",
                "responsible": "Custodio API",
                "description": "Movimiento ficticio por API",
            },
        )
        self.assertEqual(status, 201)
        self.assertEqual(movement["operation"], "entrega")
        status, history = self._request("GET", f"/evidencias/{evidence_id}")
        self.assertEqual(status, 200)
        self.assertEqual(len(history["history"]), 2)
        status, chain = self._request("GET", "/cadena?limit=10&offset=0")
        self.assertEqual(status, 200)
        self.assertEqual(len(chain["events"]), 2)
        status, verification = self._request("GET", "/verificar")
        self.assertEqual(status, 200)
        self.assertEqual(verification["final_result"], "ÍNTEGRO")
        self.assertTrue(Path(verification["report_file"]).is_file())
        status, state = self._request("GET", "/estado")
        self.assertEqual(status, 200)
        self.assertEqual(state["status"], "ok")
        status, invalid = self._request("POST", "/evidencias", {"unexpected": True})
        self.assertEqual(status, 400)
        self.assertIn("error", invalid)
        status, invalid_unicode = self._request(
            "POST",
            "/evidencias",
            {
                "name": "\ud800",
                "description": "Caso negativo ficticio",
                "file_path": str(self.source),
                "responsible": "Operador API",
            },
        )
        self.assertEqual(status, 400)
        status, missing_file = self._request(
            "POST",
            "/evidencias",
            {
                "name": "Archivo ausente",
                "description": "Caso negativo ficticio",
                "file_path": str(self.source.with_name("no-existe")),
                "responsible": "Operador API",
            },
        )
        self.assertEqual(status, 422)
        status, unsupported = self._request("PUT", "/cadena")
        self.assertEqual(status, 501)
        self.assertIn("error", unsupported)
        status, report = self._request("POST", "/reportes", {})
        self.assertEqual(status, 201)
        self.assertTrue(Path(report["report_file"]).is_file())


if __name__ == "__main__":
    unittest.main()
