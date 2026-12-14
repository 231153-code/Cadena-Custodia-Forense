package org.example.sustcustodia;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashSet;
import java.util.Set;

import javax.sql.DataSource;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.dao.DataAccessException;

@SpringBootTest
class SqliteConnectionTest {

    private static final Path TEMP_DIRECTORY = createTempDirectory();
    private static final Path DATABASE_FILE = TEMP_DIRECTORY.resolve("schema-test.db");
    private static final String INITIAL_HASH = "b".repeat(64);
    private static final String FILE_HASH = "a".repeat(64);
    private static final String FIRST_EVENT_HASH = "c".repeat(64);
    private static final String SECOND_EVENT_HASH = "d".repeat(64);

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private DataSource dataSource;

    @DynamicPropertySource
    static void databasePath(DynamicPropertyRegistry registry) {
        registry.add("SUST_DB_PATH", () -> DATABASE_FILE.toString());
        TestSecurityProperties.register(registry);
    }

    @AfterAll
    static void removeTemporaryDatabase() throws IOException {
        Files.deleteIfExists(DATABASE_FILE.resolveSibling(DATABASE_FILE.getFileName() + "-wal"));
        Files.deleteIfExists(DATABASE_FILE.resolveSibling(DATABASE_FILE.getFileName() + "-shm"));
        Files.deleteIfExists(DATABASE_FILE);
        Files.deleteIfExists(TEMP_DIRECTORY);
    }

    @Test
    void schemaAndConnectionPragmasAreEnforced() throws SQLException {
        assertPragmasOnFreshPhysicalConnections();
        assertAllEightTablesExist();
        assertSeedRolesExist();
        createTestUsers();
        assertForeignKeysRejectUnknownUsers();
        insertEvidence();
        assertEvidenceInsertAndReplaceAreProtected();
        assertSha256FormatsAreEnforced();
        assertUsersWithoutRolesCannotRecordCustody();
        assertSnapshotsMustMatchUserNames();
        insertFirstAndSecondEvents();
        assertCustodyEventsCannotBeReplaced();
        assertInvalidSequenceAndPreviousHashAreRejected();
        assertEventsAndEvidenceCannotBeModifiedOrDeleted();
        assertFailedChainAdvanceRollsBackEventInsert();
        assertEvidenceSustTrackingConstraints();
        assertSustOperationConstraints();
    }

    private void assertPragmasOnFreshPhysicalConnections() throws SQLException {
        try (Connection first = dataSource.getConnection();
             Connection second = dataSource.getConnection()) {
            assertEquals(1, pragmaValue(first, "foreign_keys"));
            assertEquals(1, pragmaValue(first, "recursive_triggers"));
            assertEquals(1, pragmaValue(second, "foreign_keys"));
            assertEquals(1, pragmaValue(second, "recursive_triggers"));
        }
    }

    private int pragmaValue(Connection connection, String pragma) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery("PRAGMA " + pragma)) {
            if (!resultSet.next()) {
                throw new SQLException("PRAGMA returned no result: " + pragma);
            }
            return resultSet.getInt(1);
        }
    }

    private void assertAllEightTablesExist() {
        Set<String> tables = new HashSet<>(jdbcTemplate.queryForList(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            String.class
        ));
        assertEquals(Set.of(
            "roles",
            "users",
            "user_roles",
            "evidence",
            "custody_events",
            "sust_tracking",
            "evidence_sust_tracking",
            "sust_operations",
            "sust_tracking_integrity"
        ), tables);
    }

    private void assertSeedRolesExist() {
        assertEquals(4, jdbcTemplate.queryForObject("SELECT COUNT(*) FROM roles", Integer.class));
        assertEquals(1, jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM roles WHERE role_code = 'ADMINISTRADOR'", Integer.class
        ));
        assertEquals(1, jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM roles WHERE role_code = 'REGISTRADOR'", Integer.class
        ));
        assertEquals(1, jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM roles WHERE role_code = 'CUSTODIO'", Integer.class
        ));
        assertEquals(1, jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM roles WHERE role_code = 'AUDITOR'", Integer.class
        ));
    }

    private void createTestUsers() {
        insertUser("test-registrar", "Registrar Uno", "ACTIVE");
        insertUser("test-custodian-1", "Custodio Uno", "ACTIVE");
        insertUser("test-custodian-2", "Custodio Dos", "ACTIVE");
        insertUser("test-no-role", "Usuario Sin Rol", "ACTIVE");
        insertUser("test-inactive-custodian", "Custodio Inactivo", "INACTIVE");

        jdbcTemplate.update(
            "INSERT INTO user_roles (user_id, role_code) VALUES (?, ?)",
            "test-registrar", "REGISTRADOR"
        );
        jdbcTemplate.update(
            "INSERT INTO user_roles (user_id, role_code) VALUES (?, ?)",
            "test-custodian-1", "CUSTODIO"
        );
        jdbcTemplate.update(
            "INSERT INTO user_roles (user_id, role_code) VALUES (?, ?)",
            "test-custodian-2", "CUSTODIO"
        );
        jdbcTemplate.update(
            "INSERT INTO user_roles (user_id, role_code) VALUES (?, ?)",
            "test-inactive-custodian", "CUSTODIO"
        );
    }

    private void insertUser(String userId, String fullName, String status) {
        jdbcTemplate.update(
            """
                INSERT INTO users (
                    user_id, username, full_name, email, password_hash,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
            userId,
            userId,
            fullName,
            userId + "@example.test",
            "test-only-password-hash",
            status,
            "2026-01-01T00:00:00.000Z",
            "2026-01-01T00:00:00.000Z"
        );
    }

    private void assertForeignKeysRejectUnknownUsers() {
        assertThrows(DataAccessException.class, () -> jdbcTemplate.update(
            "INSERT INTO user_roles (user_id, role_code) VALUES (?, ?)",
            "unknown-user", "AUDITOR"
        ));
    }

    private void insertEvidence() {
        jdbcTemplate.update(
            """
                INSERT INTO evidence (
                    evidence_id, name, description, original_filename, storage_key,
                    size_bytes, mime_type, hash_algorithm, content_hash,
                    registered_by_user_id, registered_at, initial_chain_version,
                    initial_chain_hash, custody_event_count, custody_head_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
            "test-evidence",
            "Evidencia de prueba",
            "Datos ficticios para pruebas",
            "test.txt",
            "test-storage-key",
            4,
            "text/plain",
            "SHA-256",
            FILE_HASH,
            "test-registrar",
            "2026-01-01T00:00:00.000Z",
            1,
            INITIAL_HASH,
            0,
            INITIAL_HASH
        );
    }

    private void assertEvidenceInsertAndReplaceAreProtected() {
        assertThrows(DataAccessException.class, () -> insertEvidenceWith(
            "other-evidence-id", "test-storage-key", 0, INITIAL_HASH
        ));
        assertThrows(DataAccessException.class, () -> insertEvidenceWith(
            "test-evidence", "other-storage-key", 0, INITIAL_HASH
        ));
        assertThrows(DataAccessException.class, () -> insertEvidenceWith(
            "bad-initial-count", "bad-count-key", 1, INITIAL_HASH
        ));
        assertThrows(DataAccessException.class, () -> insertEvidenceWith(
            "bad-initial-head", "bad-head-key", 0, "e".repeat(64)
        ));
    }

    private void assertSha256FormatsAreEnforced() {
        assertThrows(DataAccessException.class, () -> insertEvidenceWithHashes(
            "bad-content-hash-length",
            "bad-content-hash-length-key",
            "a".repeat(63),
            INITIAL_HASH,
            INITIAL_HASH
        ));
        assertThrows(DataAccessException.class, () -> insertEvidenceWithHashes(
            "bad-content-hash-characters",
            "bad-content-hash-characters-key",
            "g" + "a".repeat(63),
            INITIAL_HASH,
            INITIAL_HASH
        ));
        assertThrows(DataAccessException.class, () -> insertEvidenceWithHashes(
            "bad-initial-hash",
            "bad-initial-hash-key",
            FILE_HASH,
            "b".repeat(63),
            "b".repeat(63)
        ));
        assertThrows(DataAccessException.class, () -> insertEvidenceWithHashes(
            "bad-head-hash",
            "bad-head-hash-key",
            FILE_HASH,
            INITIAL_HASH,
            "g" + "b".repeat(63)
        ));
        assertThrows(DataAccessException.class, () -> insertEvent(
            "test-event-bad-previous-hash",
            1,
            "g" + "b".repeat(63),
            FIRST_EVENT_HASH,
            "test-registrar",
            null,
            null,
            null,
            null,
            "REGISTRO"
        ));
        assertThrows(DataAccessException.class, () -> insertEvent(
            "test-event-bad-event-hash-length",
            1,
            INITIAL_HASH,
            "c".repeat(63),
            "test-registrar",
            null,
            null,
            null,
            null,
            "REGISTRO"
        ));
    }

    private void insertEvidenceWithHashes(
        String evidenceId,
        String storageKey,
        String contentHash,
        String initialHash,
        String headHash
    ) {
        jdbcTemplate.update(
            """
                INSERT INTO evidence (
                    evidence_id, name, description, original_filename, storage_key,
                    size_bytes, mime_type, hash_algorithm, content_hash,
                    registered_by_user_id, registered_at, initial_chain_version,
                    initial_chain_hash, custody_event_count, custody_head_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
            evidenceId,
            "Evidencia de prueba",
            "Datos ficticios",
            "test.txt",
            storageKey,
            4,
            "text/plain",
            "SHA-256",
            contentHash,
            "test-registrar",
            "2026-01-01T00:00:00.000Z",
            1,
            initialHash,
            0,
            headHash
        );
    }

    private void insertEvidenceWith(String evidenceId, String storageKey, int count, String headHash) {
        jdbcTemplate.update(
            """
                INSERT OR REPLACE INTO evidence (
                    evidence_id, name, description, original_filename, storage_key,
                    size_bytes, mime_type, hash_algorithm, content_hash,
                    registered_by_user_id, registered_at, initial_chain_version,
                    initial_chain_hash, custody_event_count, custody_head_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
            evidenceId,
            "Evidencia de prueba",
            "Datos ficticios",
            "test.txt",
            storageKey,
            4,
            "text/plain",
            "SHA-256",
            FILE_HASH,
            "test-registrar",
            "2026-01-01T00:00:00.000Z",
            1,
            INITIAL_HASH,
            count,
            headHash
        );
    }

    private void assertUsersWithoutRolesCannotRecordCustody() {
        assertThrows(DataAccessException.class, () -> insertEvent(
            "test-event-no-role",
            1,
            INITIAL_HASH,
            FIRST_EVENT_HASH,
            "test-no-role",
            null,
            null,
            null,
            null,
            "REGISTRO"
        ));
        assertThrows(DataAccessException.class, () -> insertEvent(
            "test-event-inactive-custodian",
            1,
            INITIAL_HASH,
            FIRST_EVENT_HASH,
            "test-registrar",
            "test-inactive-custodian",
            "Custodio Inactivo",
            null,
            null,
            "REGISTRO"
        ));
    }

    private void assertSnapshotsMustMatchUserNames() {
        assertThrows(DataAccessException.class, () -> insertEvent(
            "test-event-wrong-snapshot",
            1,
            INITIAL_HASH,
            FIRST_EVENT_HASH,
            "test-registrar",
            "test-custodian-1",
            "Nombre Alterado",
            null,
            null,
            "REGISTRO"
        ));
        assertThrows(DataAccessException.class, () -> insertEvent(
            "test-event-wrong-receiver-snapshot",
            1,
            INITIAL_HASH,
            FIRST_EVENT_HASH,
            "test-registrar",
            null,
            null,
            "test-custodian-1",
            "Nombre de receptor incorrecto",
            "REGISTRO"
        ));
    }

    private void insertFirstAndSecondEvents() {
        insertEvent(
            "test-event-1",
            1,
            INITIAL_HASH,
            FIRST_EVENT_HASH,
            "test-registrar",
            null,
            null,
            "test-custodian-1",
            "Custodio Uno",
            "REGISTRO"
        );
        assertEvidenceChain(1, FIRST_EVENT_HASH);

        insertEvent(
            "test-event-2",
            2,
            FIRST_EVENT_HASH,
            SECOND_EVENT_HASH,
            "test-registrar",
            "test-custodian-1",
            "Custodio Uno",
            "test-custodian-2",
            "Custodio Dos",
            "TRANSFERENCIA"
        );
        assertEvidenceChain(2, SECOND_EVENT_HASH);
    }

    private void insertEvent(
        String eventId,
        int sequence,
        String previousHash,
        String eventHash,
        String recorderId,
        String deliveredById,
        String deliveredByName,
        String receivedById,
        String receivedByName,
        String action
    ) {
        jdbcTemplate.update(
            """
                INSERT INTO custody_events (
                    event_id, evidence_id, sequence_no, action, reason,
                    delivered_by_user_id, delivered_by_name_snapshot,
                    received_by_user_id, received_by_name_snapshot,
                    recorded_by_user_id, occurred_at, recorded_at,
                    canonical_version, previous_event_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
            eventId,
            "test-evidence",
            sequence,
            action,
            "Motivo ficticio",
            deliveredById,
            deliveredByName,
            receivedById,
            receivedByName,
            recorderId,
            "2026-01-01T00:00:00.000Z",
            "2026-01-01T00:00:01.000Z",
            1,
            previousHash,
            eventHash
        );
    }

    private void assertEvidenceChain(int expectedCount, String expectedHeadHash) {
        assertEquals(expectedCount, jdbcTemplate.queryForObject(
            "SELECT custody_event_count FROM evidence WHERE evidence_id = 'test-evidence'",
            Integer.class
        ));
        assertEquals(expectedHeadHash, jdbcTemplate.queryForObject(
            "SELECT custody_head_hash FROM evidence WHERE evidence_id = 'test-evidence'",
            String.class
        ));
    }

    private void assertInvalidSequenceAndPreviousHashAreRejected() {
        assertThrows(DataAccessException.class, () -> insertEvent(
            "test-event-wrong-sequence",
            4,
            SECOND_EVENT_HASH,
            "e".repeat(64),
            "test-registrar",
            null,
            null,
            null,
            null,
            "REVISION"
        ));
        assertThrows(DataAccessException.class, () -> insertEvent(
            "test-event-wrong-previous-hash",
            3,
            INITIAL_HASH,
            "f".repeat(64),
            "test-registrar",
            null,
            null,
            null,
            null,
            "REVISION"
        ));
    }

    private void assertCustodyEventsCannotBeReplaced() throws SQLException {
        assertThrows(DataAccessException.class, () -> replaceEvent(
            "test-event-1",
            3,
            SECOND_EVENT_HASH,
            "e".repeat(64)
        ));
        assertEquals(1, jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM custody_events WHERE event_id = 'test-event-1'",
            Integer.class
        ));
        assertEquals(FIRST_EVENT_HASH, jdbcTemplate.queryForObject(
            "SELECT event_hash FROM custody_events WHERE event_id = 'test-event-1'",
            String.class
        ));
        assertEvidenceChain(2, SECOND_EVENT_HASH);

        assertCompositeUniqueReplaceIsBlocked();
    }

    private void replaceEvent(String eventId, int sequence, String previousHash, String eventHash) {
        jdbcTemplate.update(
            """
                INSERT OR REPLACE INTO custody_events (
                    event_id, evidence_id, sequence_no, action, reason,
                    delivered_by_user_id, delivered_by_name_snapshot,
                    received_by_user_id, received_by_name_snapshot,
                    recorded_by_user_id, occurred_at, recorded_at,
                    canonical_version, previous_event_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
            eventId,
            "test-evidence",
            sequence,
            "REVISION",
            "Intento ficticio de reemplazo",
            null,
            null,
            null,
            null,
            "test-registrar",
            "2026-01-01T00:00:00.000Z",
            "2026-01-01T00:00:01.000Z",
            1,
            previousHash,
            eventHash
        );
    }

    private void assertCompositeUniqueReplaceIsBlocked() throws SQLException {
        try (Connection connection = dataSource.getConnection()) {
            connection.setAutoCommit(false);
            try {
                try (Statement statement = connection.createStatement()) {
                    statement.execute("DROP TRIGGER custody_events_validate_append");
                    statement.execute("DROP TRIGGER evidence_protect_metadata");
                }

                assertThrows(SQLException.class, () -> {
                    try (PreparedStatement statement = connection.prepareStatement("""
                        INSERT OR REPLACE INTO custody_events (
                            event_id, evidence_id, sequence_no, action, reason,
                            delivered_by_user_id, delivered_by_name_snapshot,
                            received_by_user_id, received_by_name_snapshot,
                            recorded_by_user_id, occurred_at, recorded_at,
                            canonical_version, previous_event_hash, event_hash
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """)) {
                        statement.setString(1, "test-event-sequence-replacement");
                        statement.setString(2, "test-evidence");
                        statement.setInt(3, 2);
                        statement.setString(4, "REVISION");
                        statement.setString(5, "Intento ficticio de reemplazo");
                        statement.setNull(6, java.sql.Types.VARCHAR);
                        statement.setNull(7, java.sql.Types.VARCHAR);
                        statement.setNull(8, java.sql.Types.VARCHAR);
                        statement.setNull(9, java.sql.Types.VARCHAR);
                        statement.setString(10, "test-registrar");
                        statement.setString(11, "2026-01-01T00:00:00.000Z");
                        statement.setString(12, "2026-01-01T00:00:01.000Z");
                        statement.setInt(13, 1);
                        statement.setString(14, FIRST_EVENT_HASH);
                        statement.setString(15, "f".repeat(64));
                        statement.executeUpdate();
                    }
                });

                assertEquals(1, queryInt(connection,
                    "SELECT COUNT(*) FROM custody_events WHERE event_id = 'test-event-2'"));
                assertEquals(0, queryInt(connection,
                    "SELECT COUNT(*) FROM custody_events "
                        + "WHERE event_id = 'test-event-sequence-replacement'"));
                assertEquals(2, queryInt(connection,
                    "SELECT custody_event_count FROM evidence WHERE evidence_id = 'test-evidence'"));
                assertEquals(SECOND_EVENT_HASH, queryString(connection,
                    "SELECT custody_head_hash FROM evidence WHERE evidence_id = 'test-evidence'"));
            } finally {
                connection.rollback();
            }
        }
    }

    private int queryInt(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            if (!resultSet.next()) {
                throw new SQLException("La consulta no devolvió filas");
            }
            return resultSet.getInt(1);
        }
    }

    private String queryString(Connection connection, String sql) throws SQLException {
        try (Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(sql)) {
            if (!resultSet.next()) {
                throw new SQLException("La consulta no devolvió filas");
            }
            return resultSet.getString(1);
        }
    }

    private void assertEventsAndEvidenceCannotBeModifiedOrDeleted() {
        assertThrows(DataAccessException.class, () -> jdbcTemplate.update(
            "UPDATE custody_events SET reason = 'alterado' WHERE event_id = 'test-event-1'"
        ));
        assertThrows(DataAccessException.class, () -> jdbcTemplate.update(
            "DELETE FROM custody_events WHERE event_id = 'test-event-1'"
        ));
        assertThrows(DataAccessException.class, () -> jdbcTemplate.update(
            "DELETE FROM evidence WHERE evidence_id = 'test-evidence'"
        ));
        assertThrows(DataAccessException.class, () -> jdbcTemplate.update(
            "UPDATE evidence SET name = 'alterado' WHERE evidence_id = 'test-evidence'"
        ));
        assertThrows(DataAccessException.class, () -> jdbcTemplate.update(
            "UPDATE evidence SET initial_chain_hash = ? WHERE evidence_id = 'test-evidence'",
            "9".repeat(64)
        ));
    }

    private void assertFailedChainAdvanceRollsBackEventInsert() {
        jdbcTemplate.execute("""
            CREATE TRIGGER test_fail_chain_advance
            BEFORE UPDATE OF custody_head_hash ON evidence
            WHEN NEW.evidence_id = 'test-evidence'
            BEGIN
                SELECT RAISE(ABORT, 'fallo de prueba en avance');
            END
            """);

        assertThrows(DataAccessException.class, () -> insertEvent(
            "test-event-rollback",
            3,
            SECOND_EVENT_HASH,
            "e".repeat(64),
            "test-registrar",
            null,
            null,
            null,
            null,
            "REVISION"
        ));

        assertEquals(2, jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM custody_events WHERE evidence_id = 'test-evidence'",
            Integer.class
        ));
        assertEvidenceChain(2, SECOND_EVENT_HASH);
        jdbcTemplate.execute("DROP TRIGGER test_fail_chain_advance");
    }

    private void assertEvidenceSustTrackingConstraints() {
        insertSustTracking();
        insertEvidenceSustTracking("test-evidence", "test-tracking", "test-registrar");

        assertThrows(DataAccessException.class, () -> insertEvidenceSustTracking(
            "test-evidence", "test-tracking", "test-registrar"
        ));
        assertThrows(DataAccessException.class, () -> insertEvidenceSustTracking(
            "unknown-evidence", "test-tracking", "test-registrar"
        ));
        assertThrows(DataAccessException.class, () -> insertEvidenceSustTracking(
            "test-evidence", "unknown-tracking", "test-registrar"
        ));
        assertThrows(DataAccessException.class, () -> insertEvidenceSustTracking(
            "test-evidence", "test-tracking", "unknown-user"
        ));
    }

    private void insertSustTracking() {
        jdbcTemplate.update(
            """
                INSERT INTO sust_tracking (
                    local_tracking_id, public_code, sust_tracking_uuid,
                    sust_application_uuid, sust_flow_uuid, flow_version,
                    title, external_reference, registered_at, last_consulted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
            "test-tracking",
            "SUST-TEST-CODE",
            null,
            null,
            null,
            null,
            "Seguimiento ficticio",
            null,
            "2026-01-01T00:00:00.000Z",
            null
        );
    }

    private void insertEvidenceSustTracking(String evidenceId, String trackingId, String userId) {
        jdbcTemplate.update(
            """
                INSERT INTO evidence_sust_tracking (
                    evidence_id, local_tracking_id, linked_by_user_id, linked_at
                ) VALUES (?, ?, ?, ?)
                """,
            evidenceId,
            trackingId,
            userId,
            "2026-01-01T00:00:00.000Z"
        );
    }

    private void assertSustOperationConstraints() {
        assertThrows(DataAccessException.class, () -> insertSustOperation(
            "test-post-event-no-remote-id",
            "POST_EVENTO",
            "test-tracking",
            null,
            "test-idempotency-event",
            FILE_HASH,
            "{}",
            "PENDING",
            "test-registrar"
        ));

        assertThrows(DataAccessException.class, () -> insertSustOperation(
            "test-invalid-post-without-idempotency",
            "POST_SEGUIMIENTO",
            null,
            null,
            null,
            null,
            null,
            "PENDING",
            "test-registrar"
        ));
        assertThrows(DataAccessException.class, () -> insertSustOperation(
            "test-invalid-get-with-idempotency",
            "GET_CONFIGURACION",
            null,
            null,
            "unexpected-key",
            null,
            null,
            "PENDING",
            "test-registrar"
        ));
        assertThrows(DataAccessException.class, () -> insertSustOperation(
            "test-invalid-get-without-code",
            "GET_SEGUIMIENTO",
            null,
            null,
            null,
            null,
            null,
            "PENDING",
            "test-registrar"
        ));
        assertThrows(DataAccessException.class, () -> insertSustOperation(
            "test-invalid-request-hash",
            "POST_SEGUIMIENTO",
            null,
            null,
            "test-idempotency-invalid-hash",
            "g" + "a".repeat(63),
            "{}",
            "PENDING",
            "test-registrar"
        ));
        assertThrows(DataAccessException.class, () -> insertSustOperation(
            "test-invalid-operation-user",
            "GET_CONFIGURACION",
            null,
            null,
            null,
            null,
            null,
            "PENDING",
            "unknown-user"
        ));

        insertSustOperation(
            "test-get-config",
            "GET_CONFIGURACION",
            null,
            null,
            null,
            null,
            null,
            "SUCCEEDED",
            "test-registrar"
        );
        insertSustOperation(
            "test-get-tracking",
            "GET_SEGUIMIENTO",
            "test-tracking",
            "SUST-TEST-CODE",
            null,
            null,
            null,
            "SUCCEEDED",
            "test-registrar"
        );
        insertSustOperation(
            "test-post-tracking",
            "POST_SEGUIMIENTO",
            null,
            null,
            "test-idempotency-create",
            FILE_HASH,
            "{}",
            "PENDING",
            "test-registrar"
        );
        assertThrows(DataAccessException.class, () -> insertSustOperation(
            "test-duplicate-idempotency",
            "POST_SEGUIMIENTO",
            null,
            null,
            "test-idempotency-create",
            FILE_HASH,
            "{}",
            "PENDING",
            "test-registrar"
        ));
    }

    private void insertSustOperation(
        String operationId,
        String operationType,
        String trackingId,
        String publicCode,
        String idempotencyKey,
        String requestHash,
        String requestPayload,
        String status,
        String requestedBy
    ) {
        jdbcTemplate.update(
            """
                INSERT INTO sust_operations (
                    operation_id, operation_type, local_tracking_id,
                    target_public_code, idempotency_key, request_hash,
                    request_payload_json, status, response_http_status,
                    response_summary_json, requested_by_user_id, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
            operationId,
            operationType,
            trackingId,
            publicCode,
            idempotencyKey,
            requestHash,
            requestPayload,
            status,
            null,
            null,
            requestedBy,
            "2026-01-01T00:00:00.000Z",
            "2026-01-01T00:00:00.000Z"
        );
    }

    private static Path createTempDirectory() {
        try {
            Path buildDirectory = Path.of("target");
            Files.createDirectories(buildDirectory);
            return Files.createTempDirectory(buildDirectory, "sust-custodia-sqlite-test-");
        } catch (IOException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }
}
