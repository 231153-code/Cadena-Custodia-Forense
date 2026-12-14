CREATE TABLE IF NOT EXISTS roles (
    role_code TEXT NOT NULL PRIMARY KEY
        CHECK (role_code IN (
            'ADMINISTRADOR', 'REGISTRADOR', 'CUSTODIO', 'AUDITOR'
        )),
    description TEXT NOT NULL
        CHECK (length(trim(description)) > 0)
);

CREATE TABLE IF NOT EXISTS users (
    user_id TEXT NOT NULL PRIMARY KEY
        CHECK (length(trim(user_id)) > 0),
    username TEXT NOT NULL UNIQUE COLLATE NOCASE
        CHECK (length(trim(username)) > 0),
    full_name TEXT NOT NULL
        CHECK (length(trim(full_name)) > 0),
    email TEXT NOT NULL UNIQUE COLLATE NOCASE
        CHECK (length(trim(email)) > 0),
    password_hash TEXT NOT NULL
        CHECK (length(trim(password_hash)) > 0),
    status TEXT NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'INACTIVE')),
    created_at TEXT NOT NULL
        CHECK (length(trim(created_at)) > 0),
    updated_at TEXT NOT NULL
        CHECK (length(trim(updated_at)) > 0)
);

CREATE TABLE IF NOT EXISTS user_roles (
    user_id TEXT NOT NULL
        REFERENCES users(user_id) ON DELETE RESTRICT,
    role_code TEXT NOT NULL
        REFERENCES roles(role_code) ON DELETE RESTRICT,
    PRIMARY KEY (user_id, role_code)
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT NOT NULL PRIMARY KEY
        CHECK (length(trim(evidence_id)) > 0),
    name TEXT NOT NULL
        CHECK (length(trim(name)) > 0),
    description TEXT,
    original_filename TEXT NOT NULL
        CHECK (length(trim(original_filename)) > 0),
    storage_key TEXT NOT NULL UNIQUE
        CHECK (length(trim(storage_key)) > 0),
    size_bytes INTEGER NOT NULL
        CHECK (typeof(size_bytes) = 'integer' AND size_bytes >= 0),
    mime_type TEXT NOT NULL
        CHECK (length(trim(mime_type)) > 0),
    hash_algorithm TEXT NOT NULL DEFAULT 'SHA-256'
        CHECK (hash_algorithm = 'SHA-256'),
    content_hash TEXT NOT NULL
        CHECK (
            length(content_hash) = 64
            AND content_hash NOT GLOB '*[^0-9a-f]*'
        ),
    registered_by_user_id TEXT NOT NULL
        REFERENCES users(user_id) ON DELETE RESTRICT,
    registered_at TEXT NOT NULL
        CHECK (length(trim(registered_at)) > 0),
    initial_chain_version INTEGER NOT NULL DEFAULT 1
        CHECK (
            typeof(initial_chain_version) = 'integer'
            AND initial_chain_version = 1
        ),
    initial_chain_hash TEXT NOT NULL
        CHECK (
            length(initial_chain_hash) = 64
            AND initial_chain_hash NOT GLOB '*[^0-9a-f]*'
        ),
    custody_event_count INTEGER NOT NULL DEFAULT 0
        CHECK (
            typeof(custody_event_count) = 'integer'
            AND custody_event_count >= 0
        ),
    custody_head_hash TEXT NOT NULL
        CHECK (
            length(custody_head_hash) = 64
            AND custody_head_hash NOT GLOB '*[^0-9a-f]*'
        )
);

CREATE TABLE IF NOT EXISTS custody_events (
    event_id TEXT NOT NULL PRIMARY KEY
        CHECK (length(trim(event_id)) > 0),
    evidence_id TEXT NOT NULL
        REFERENCES evidence(evidence_id) ON DELETE RESTRICT,
    sequence_no INTEGER NOT NULL
        CHECK (typeof(sequence_no) = 'integer' AND sequence_no > 0),
    action TEXT NOT NULL
        CHECK (length(trim(action)) > 0),
    reason TEXT NOT NULL
        CHECK (length(trim(reason)) > 0),
    delivered_by_user_id TEXT
        REFERENCES users(user_id) ON DELETE RESTRICT,
    delivered_by_name_snapshot TEXT,
    received_by_user_id TEXT
        REFERENCES users(user_id) ON DELETE RESTRICT,
    received_by_name_snapshot TEXT,
    recorded_by_user_id TEXT NOT NULL
        REFERENCES users(user_id) ON DELETE RESTRICT,
    occurred_at TEXT NOT NULL
        CHECK (length(trim(occurred_at)) > 0),
    recorded_at TEXT NOT NULL
        CHECK (length(trim(recorded_at)) > 0),
    canonical_version INTEGER NOT NULL
        CHECK (typeof(canonical_version) = 'integer' AND canonical_version = 1),
    previous_event_hash TEXT NOT NULL
        CHECK (
            length(previous_event_hash) = 64
            AND previous_event_hash NOT GLOB '*[^0-9a-f]*'
        ),
    event_hash TEXT NOT NULL
        CHECK (
            length(event_hash) = 64
            AND event_hash NOT GLOB '*[^0-9a-f]*'
        ),
    UNIQUE (evidence_id, sequence_no),
    UNIQUE (evidence_id, event_hash),
    CHECK (
        (delivered_by_user_id IS NULL AND delivered_by_name_snapshot IS NULL)
        OR (
            delivered_by_user_id IS NOT NULL
            AND delivered_by_name_snapshot IS NOT NULL
            AND length(trim(delivered_by_name_snapshot)) > 0
        )
    ),
    CHECK (
        (received_by_user_id IS NULL AND received_by_name_snapshot IS NULL)
        OR (
            received_by_user_id IS NOT NULL
            AND received_by_name_snapshot IS NOT NULL
            AND length(trim(received_by_name_snapshot)) > 0
        )
    ),
    CHECK (
        delivered_by_user_id IS NULL
        OR received_by_user_id IS NULL
        OR delivered_by_user_id <> received_by_user_id
    ),
    CHECK (
        upper(trim(action)) <> 'TRANSFERENCIA'
        OR (
            delivered_by_user_id IS NOT NULL
            AND received_by_user_id IS NOT NULL
        )
    )
);

CREATE TABLE IF NOT EXISTS sust_tracking (
    local_tracking_id TEXT NOT NULL PRIMARY KEY
        CHECK (length(trim(local_tracking_id)) > 0),
    public_code TEXT NOT NULL UNIQUE
        CHECK (length(trim(public_code)) > 0),
    sust_tracking_uuid TEXT UNIQUE,
    sust_application_uuid TEXT,
    sust_flow_uuid TEXT,
    flow_version INTEGER
        CHECK (flow_version IS NULL OR flow_version > 0),
    title TEXT,
    external_reference TEXT,
    registered_at TEXT NOT NULL
        CHECK (length(trim(registered_at)) > 0),
    last_consulted_at TEXT
);

CREATE TABLE IF NOT EXISTS evidence_sust_tracking (
    evidence_id TEXT NOT NULL
        REFERENCES evidence(evidence_id) ON DELETE RESTRICT,
    local_tracking_id TEXT NOT NULL
        REFERENCES sust_tracking(local_tracking_id) ON DELETE RESTRICT,
    linked_by_user_id TEXT NOT NULL
        REFERENCES users(user_id) ON DELETE RESTRICT,
    linked_at TEXT NOT NULL
        CHECK (length(trim(linked_at)) > 0),
    PRIMARY KEY (evidence_id, local_tracking_id)
);

CREATE TABLE IF NOT EXISTS sust_operations (
    operation_id TEXT NOT NULL PRIMARY KEY
        CHECK (length(trim(operation_id)) > 0),
    operation_type TEXT NOT NULL
        CHECK (operation_type IN (
            'GET_CONFIGURACION',
            'POST_SEGUIMIENTO',
            'GET_SEGUIMIENTO',
            'POST_EVENTO'
        )),
    local_tracking_id TEXT
        REFERENCES sust_tracking(local_tracking_id) ON DELETE RESTRICT,
    target_public_code TEXT,
    idempotency_key TEXT UNIQUE,
    request_hash TEXT,
    request_payload_json TEXT,
    status TEXT NOT NULL
        CHECK (status IN ('PENDING', 'SUCCEEDED', 'FAILED', 'UNKNOWN')),
    response_http_status INTEGER
        CHECK (
            response_http_status IS NULL
            OR (
                typeof(response_http_status) = 'integer'
                AND response_http_status BETWEEN 100 AND 599
            )
        ),
    response_summary_json TEXT,
    requested_by_user_id TEXT
        REFERENCES users(user_id) ON DELETE RESTRICT,
    created_at TEXT NOT NULL
        CHECK (length(trim(created_at)) > 0),
    updated_at TEXT NOT NULL
        CHECK (length(trim(updated_at)) > 0),
    CHECK (
        idempotency_key IS NULL
        OR (
            length(idempotency_key) BETWEEN 1 AND 128
            AND idempotency_key NOT GLOB '*[^A-Za-z0-9._:-]*'
        )
    ),
    CHECK (
        request_hash IS NULL
        OR (
            length(request_hash) = 64
            AND request_hash NOT GLOB '*[^0-9a-f]*'
        )
    ),
    CHECK (
        (
            operation_type IN ('POST_SEGUIMIENTO', 'POST_EVENTO')
            AND idempotency_key IS NOT NULL
            AND request_hash IS NOT NULL
            AND request_payload_json IS NOT NULL
        )
        OR (
            operation_type IN ('GET_CONFIGURACION', 'GET_SEGUIMIENTO')
            AND idempotency_key IS NULL
            AND request_hash IS NULL
            AND request_payload_json IS NULL
        )
    ),
    CHECK (
        operation_type <> 'GET_SEGUIMIENTO'
        OR (
            target_public_code IS NOT NULL
            AND length(trim(target_public_code)) > 0
        )
    ),
    CHECK (
        operation_type <> 'POST_EVENTO'
        OR local_tracking_id IS NOT NULL
    )
);

INSERT OR IGNORE INTO roles (role_code, description) VALUES
    ('ADMINISTRADOR', 'Administración de cuentas y asignaciones de roles'),
    ('REGISTRADOR', 'Registro de evidencias'),
    ('CUSTODIO', 'Entrega y recepción de evidencias'),
    ('AUDITOR', 'Consulta y verificación sin modificación');

CREATE INDEX IF NOT EXISTS idx_user_roles_role_user
    ON user_roles (role_code, user_id);

CREATE INDEX IF NOT EXISTS idx_evidence_registered_at
    ON evidence (registered_at);

CREATE INDEX IF NOT EXISTS idx_custody_events_delivered_by
    ON custody_events (delivered_by_user_id);

CREATE INDEX IF NOT EXISTS idx_custody_events_received_by
    ON custody_events (received_by_user_id);

CREATE INDEX IF NOT EXISTS idx_custody_events_recorded_by
    ON custody_events (recorded_by_user_id);

CREATE INDEX IF NOT EXISTS idx_evidence_sust_tracking_tracking
    ON evidence_sust_tracking (local_tracking_id, evidence_id);

CREATE INDEX IF NOT EXISTS idx_evidence_sust_tracking_linked_by
    ON evidence_sust_tracking (linked_by_user_id);

CREATE INDEX IF NOT EXISTS idx_sust_operations_status_created
    ON sust_operations (status, created_at);

CREATE INDEX IF NOT EXISTS idx_sust_operations_tracking_created
    ON sust_operations (local_tracking_id, created_at);

CREATE INDEX IF NOT EXISTS idx_sust_operations_requested_by
    ON sust_operations (requested_by_user_id, created_at);

CREATE TRIGGER IF NOT EXISTS evidence_validate_insert
BEFORE INSERT ON evidence
BEGIN
    SELECT CASE
        WHEN EXISTS (
            SELECT 1 FROM evidence
            WHERE evidence_id = NEW.evidence_id
               OR storage_key = NEW.storage_key
        )
        THEN RAISE(ABORT, 'La evidencia o storage_key ya existe')
    END;
    SELECT CASE
        WHEN NEW.custody_event_count <> 0
        THEN RAISE(ABORT, 'La cadena debe comenzar con contador cero')
    END;
    SELECT CASE
        WHEN NEW.custody_head_hash <> NEW.initial_chain_hash
        THEN RAISE(ABORT, 'La cabeza inicial debe coincidir con initial_chain_hash')
    END;
END;

CREATE TRIGGER IF NOT EXISTS evidence_no_delete
BEFORE DELETE ON evidence
BEGIN
    SELECT RAISE(ABORT, 'No se permite eliminar una evidencia registrada');
END;

CREATE TRIGGER IF NOT EXISTS evidence_protect_metadata
BEFORE UPDATE ON evidence
WHEN
       NEW.evidence_id IS NOT OLD.evidence_id
    OR NEW.name IS NOT OLD.name
    OR NEW.description IS NOT OLD.description
    OR NEW.original_filename IS NOT OLD.original_filename
    OR NEW.storage_key IS NOT OLD.storage_key
    OR NEW.size_bytes IS NOT OLD.size_bytes
    OR NEW.mime_type IS NOT OLD.mime_type
    OR NEW.hash_algorithm IS NOT OLD.hash_algorithm
    OR NEW.content_hash IS NOT OLD.content_hash
    OR NEW.registered_by_user_id IS NOT OLD.registered_by_user_id
    OR NEW.registered_at IS NOT OLD.registered_at
    OR NEW.initial_chain_version IS NOT OLD.initial_chain_version
    OR NEW.initial_chain_hash IS NOT OLD.initial_chain_hash
    OR NEW.custody_event_count <> OLD.custody_event_count + 1
    OR NOT EXISTS (
        SELECT 1
        FROM custody_events AS event
        WHERE event.evidence_id = OLD.evidence_id
          AND event.sequence_no = NEW.custody_event_count
          AND event.previous_event_hash = OLD.custody_head_hash
          AND event.event_hash = NEW.custody_head_hash
    )
BEGIN
    SELECT RAISE(ABORT, 'Metadatos inmutables o avance de cadena inválido');
END;

CREATE TRIGGER IF NOT EXISTS custody_events_validate_append
BEFORE INSERT ON custody_events
BEGIN
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1
            FROM evidence
            WHERE evidence_id = NEW.evidence_id
              AND custody_event_count + 1 = NEW.sequence_no
              AND custody_head_hash = NEW.previous_event_hash
        )
        THEN RAISE(ABORT, 'Secuencia o hash previo de custodia inválido')
    END;
    SELECT CASE
        WHEN NOT EXISTS (
            SELECT 1
            FROM users AS user
            JOIN user_roles AS assignment
              ON assignment.user_id = user.user_id
            WHERE user.user_id = NEW.recorded_by_user_id
              AND user.status = 'ACTIVE'
              AND assignment.role_code IN ('REGISTRADOR', 'CUSTODIO')
        )
        THEN RAISE(ABORT, 'El usuario no puede registrar eventos de custodia')
    END;
    SELECT CASE
        WHEN NEW.delivered_by_user_id IS NOT NULL
         AND NOT EXISTS (
            SELECT 1
            FROM users AS user
            JOIN user_roles AS assignment
              ON assignment.user_id = user.user_id
            WHERE user.user_id = NEW.delivered_by_user_id
              AND user.status = 'ACTIVE'
              AND assignment.role_code = 'CUSTODIO'
        )
        THEN RAISE(ABORT, 'El entregante debe ser un custodio activo')
    END;
    SELECT CASE
        WHEN NEW.received_by_user_id IS NOT NULL
         AND NOT EXISTS (
            SELECT 1
            FROM users AS user
            JOIN user_roles AS assignment
              ON assignment.user_id = user.user_id
            WHERE user.user_id = NEW.received_by_user_id
              AND user.status = 'ACTIVE'
              AND assignment.role_code = 'CUSTODIO'
        )
        THEN RAISE(ABORT, 'El receptor debe ser un custodio activo')
    END;
    SELECT CASE
        WHEN NEW.delivered_by_user_id IS NOT NULL
         AND NOT EXISTS (
            SELECT 1 FROM users
            WHERE user_id = NEW.delivered_by_user_id
              AND full_name = NEW.delivered_by_name_snapshot
        )
        THEN RAISE(ABORT, 'Snapshot del entregante no coincide con full_name')
    END;
    SELECT CASE
        WHEN NEW.received_by_user_id IS NOT NULL
         AND NOT EXISTS (
            SELECT 1 FROM users
            WHERE user_id = NEW.received_by_user_id
              AND full_name = NEW.received_by_name_snapshot
        )
        THEN RAISE(ABORT, 'Snapshot del receptor no coincide con full_name')
    END;
END;

CREATE TRIGGER IF NOT EXISTS custody_events_advance_chain
AFTER INSERT ON custody_events
BEGIN
    UPDATE evidence
       SET custody_event_count = NEW.sequence_no,
           custody_head_hash = NEW.event_hash
     WHERE evidence_id = NEW.evidence_id;
END;

CREATE TRIGGER IF NOT EXISTS custody_events_no_update
BEFORE UPDATE ON custody_events
BEGIN
    SELECT RAISE(ABORT, 'Los eventos de custodia son append-only');
END;

CREATE TRIGGER IF NOT EXISTS custody_events_no_delete
BEFORE DELETE ON custody_events
BEGIN
    SELECT RAISE(ABORT, 'No se permite eliminar eventos de custodia');
END;

CREATE TRIGGER IF NOT EXISTS sust_operations_event_requires_remote_id_insert
BEFORE INSERT ON sust_operations
WHEN NEW.operation_type = 'POST_EVENTO'
 AND NOT EXISTS (
    SELECT 1 FROM sust_tracking
    WHERE local_tracking_id = NEW.local_tracking_id
      AND sust_tracking_uuid IS NOT NULL
 )
BEGIN
    SELECT RAISE(ABORT, 'POST_EVENTO requiere un idTracking conocido');
END;

CREATE TRIGGER IF NOT EXISTS sust_operations_event_requires_remote_id_update
BEFORE UPDATE OF operation_type, local_tracking_id ON sust_operations
WHEN NEW.operation_type = 'POST_EVENTO'
 AND NOT EXISTS (
    SELECT 1 FROM sust_tracking
    WHERE local_tracking_id = NEW.local_tracking_id
      AND sust_tracking_uuid IS NOT NULL
 )
BEGIN
    SELECT RAISE(ABORT, 'POST_EVENTO requiere un idTracking conocido');
END;


-- Registro local e inmutable de cambios en el historial consultado a SUST.
CREATE TABLE IF NOT EXISTS sust_tracking_integrity (
    observation_id TEXT NOT NULL PRIMARY KEY,
    local_tracking_id TEXT NOT NULL
        REFERENCES sust_tracking(local_tracking_id) ON DELETE RESTRICT,
    operation_id TEXT NOT NULL
        REFERENCES sust_operations(operation_id) ON DELETE RESTRICT,
    previous_sha256 TEXT
        CHECK (
            previous_sha256 IS NULL
            OR (
                length(previous_sha256) = 64
                AND previous_sha256 NOT GLOB '*[^0-9a-f]*'
            )
        ),
    history_sha256 TEXT NOT NULL
        CHECK (
            length(history_sha256) = 64
            AND history_sha256 NOT GLOB '*[^0-9a-f]*'
        ),
    history_event_count INTEGER NOT NULL
        CHECK (history_event_count >= 0),
    observed_at TEXT NOT NULL
        CHECK (length(trim(observed_at)) > 0)
);

CREATE INDEX IF NOT EXISTS idx_sust_tracking_integrity_history
    ON sust_tracking_integrity(local_tracking_id, observed_at);

CREATE TRIGGER IF NOT EXISTS sust_tracking_integrity_no_update
BEFORE UPDATE ON sust_tracking_integrity
BEGIN
    SELECT RAISE(ABORT, 'Las observaciones de integridad son inmutables');
END;

CREATE TRIGGER IF NOT EXISTS sust_tracking_integrity_no_delete
BEFORE DELETE ON sust_tracking_integrity
BEGIN
    SELECT RAISE(ABORT, 'No se permite eliminar observaciones de integridad');
END;
