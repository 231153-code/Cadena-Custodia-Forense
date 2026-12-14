package org.example.sustcustodia;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import org.example.sustcustodia.crypto.ForensicHashService;
import org.example.sustcustodia.custody.CustodyAction;
import org.example.sustcustodia.custody.CustodyEventCommand;
import org.example.sustcustodia.custody.CustodyEventReceipt;
import org.example.sustcustodia.custody.CustodyService;
import org.example.sustcustodia.evidence.EvidenceReceipt;
import org.example.sustcustodia.evidence.EvidenceRegistrationRequest;
import org.example.sustcustodia.evidence.EvidenceService;
import org.example.sustcustodia.evidence.EvidenceVerificationResult;
import org.example.sustcustodia.evidence.EvidenceVerificationService;
import org.example.sustcustodia.exception.AuthorizationException;
import org.example.sustcustodia.exception.EvidenceStorageException;
import org.example.sustcustodia.exception.UserNotFoundException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

@SpringBootTest
class ForensicCoreIntegrationTest {

    private static final Path TEMP_ROOT = createTempDirectory();
    private static final Path DATABASE_FILE = TEMP_ROOT.resolve("forensic-core.db");
    private static final Path STORAGE_ROOT = TEMP_ROOT.resolve("evidence");
    private static final Path AUDIT_LOG_FILE = TEMP_ROOT.resolve("cadena.log");
    private static final Path AUDIT_HELPER = compileAuditHelper();

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private EvidenceService evidenceService;

    @Autowired
    private CustodyService custodyService;

    @Autowired
    private EvidenceVerificationService verificationService;

    @Autowired
    private ForensicHashService hashService;

    private TestUsers users;

    @DynamicPropertySource
    static void configureTemporaryPaths(DynamicPropertyRegistry registry) {
        registry.add("SUST_DB_PATH", () -> DATABASE_FILE.toString());
        registry.add("sust.storage.root", () -> STORAGE_ROOT.toString());
        registry.add("sust.audit.log-path", () -> AUDIT_LOG_FILE.toString());
        registry.add("sust.audit.helper-path", () -> AUDIT_HELPER.toString());
        TestSecurityProperties.register(registry);
    }

    @BeforeEach
    void createUsersWithFixtureRoles() {
        users = new TestUsers(
            createUser("Registrar de prueba", "REGISTRADOR"),
            createUser("Custodio uno", "CUSTODIO"),
            createUser("Custodio dos", "CUSTODIO"),
            createUser("Auditor de prueba", "AUDITOR"),
            createUser("Administrador de prueba", "ADMINISTRADOR"),
            createUser("Usuario sin rol", null)
        );
    }

    @AfterAll
    static void removeTemporaryDatabaseAndEvidence() throws IOException {
        if (Files.exists(TEMP_ROOT)) {
            List<Path> paths;
            try (Stream<Path> walk = Files.walk(TEMP_ROOT)) {
                paths = walk.sorted(java.util.Comparator.reverseOrder()).toList();
            }
            for (Path path : paths) {
                Files.deleteIfExists(path);
            }
        }
    }

    @Test
    void forensicCoreScenarios() throws Exception {
        rejectsUnknownOrUnauthorizedUsersForMutationsAndVerification();
        registersEvidenceAndTwoCryptographicallyLinkedEvents();
        verificationDetectsAlteredFileAndEvent();
        databaseRejectsWrongSequenceAndPreviousHash();
        storageAndDatabaseFailuresLeaveNoOrphanFilesOrRows();
    }

    private void registersEvidenceAndTwoCryptographicallyLinkedEvents() throws Exception {
        byte[] content = "fixture de evidencia digital\n".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        EvidenceReceipt evidence = register(content, users.registrar());

        assertEquals(sha256(content), evidence.contentHash());
        assertTrue(Files.isRegularFile(STORAGE_ROOT.resolve(evidence.evidenceId())));
        assertEquals(evidence.initialChainHash(), hashService.initialChainHash(
            evidence.evidenceId(),
            evidence.contentHash()
        ));

        CustodyEventReceipt first = custodyService.record(
            evidence.evidenceId(),
            new CustodyEventCommand(
                CustodyAction.RECEPCION,
                "Recepción inicial de la evidencia",
                null,
                users.custodianOne(),
                Instant.parse("2026-03-01T10:00:00.123Z"),
                users.registrar()
            )
        );
        CustodyEventReceipt second = custodyService.record(
            evidence.evidenceId(),
            new CustodyEventCommand(
                CustodyAction.TRANSFERENCIA,
                "Transferencia para análisis",
                users.custodianOne(),
                users.custodianTwo(),
                Instant.parse("2026-03-01T11:00:00.456Z"),
                users.registrar()
            )
        );
        CustodyEventReceipt third = custodyService.record(
            evidence.evidenceId(),
            new CustodyEventCommand(
                CustodyAction.ENTREGA,
                "Entrega para análisis externo",
                users.custodianTwo(),
                null,
                Instant.parse("2026-03-01T12:00:00.789Z"),
                users.registrar()
            )
        );

        assertEquals(1, first.sequence());
        assertEquals(2, second.sequence());
        assertEquals(3, third.sequence());
        assertEquals(evidence.initialChainHash(), first.previousEventHash());
        assertEquals(first.eventHash(), second.previousEventHash());
        assertEquals(second.eventHash(), third.previousEventHash());

        EvidenceVerificationResult result = verificationService.verify(
            evidence.evidenceId(),
            users.auditor()
        );
        assertTrue(result.valid(), result.issues().toString());
        assertTrue(result.fileValid());
        assertTrue(result.initialChainValid());
        assertTrue(result.eventsValid());
        assertTrue(result.headValid());
        assertEquals(3, result.observedEventCount());
        assertTrue(verificationService.verify(evidence.evidenceId(), users.administrator()).valid());
    }

    private void rejectsUnknownOrUnauthorizedUsersForMutationsAndVerification() throws Exception {
        byte[] content = "authorization fixture".getBytes(java.nio.charset.StandardCharsets.UTF_8);

        assertThrows(UserNotFoundException.class, () -> register(content, UUID.randomUUID().toString()));
        assertThrows(AuthorizationException.class, () -> register(content, users.noRole()));
        assertEquals(0, countRows("evidence"));
        assertEquals(0, countStorageFiles());

        EvidenceReceipt evidence = register(content, users.registrar());
        assertThrows(UserNotFoundException.class, () -> custodyService.record(
            evidence.evidenceId(),
            command(CustodyAction.RECEPCION, null, users.custodianOne(), UUID.randomUUID().toString())
        ));
        assertThrows(AuthorizationException.class, () -> custodyService.record(
            evidence.evidenceId(),
            command(CustodyAction.RECEPCION, null, users.custodianOne(), users.noRole())
        ));
        assertThrows(UserNotFoundException.class, () -> custodyService.record(
            evidence.evidenceId(),
            command(CustodyAction.RECEPCION, null, UUID.randomUUID().toString(), users.registrar())
        ));
        assertThrows(AuthorizationException.class, () -> custodyService.record(
            evidence.evidenceId(),
            command(CustodyAction.RECEPCION, null, users.noRole(), users.registrar())
        ));
        assertThrows(AuthorizationException.class, () -> verificationService.verify(
            evidence.evidenceId(),
            users.noRole()
        ));
        assertEquals(0, countRows("custody_events"));
    }

    private void verificationDetectsAlteredFileAndEvent() throws Exception {
        EvidenceReceipt evidence = register(
            "untampered fixture".getBytes(java.nio.charset.StandardCharsets.UTF_8),
            users.registrar()
        );
        custodyService.record(
            evidence.evidenceId(),
            command(CustodyAction.RECEPCION, null, users.custodianOne(), users.registrar())
        );

        Files.writeString(
            STORAGE_ROOT.resolve(evidence.evidenceId()),
            "altered fixture",
            java.nio.charset.StandardCharsets.UTF_8
        );
        jdbcTemplate.execute("DROP TRIGGER custody_events_no_update");
        jdbcTemplate.update(
            "UPDATE custody_events SET reason = ? WHERE evidence_id = ?",
            "motivo alterado fuera de la aplicación",
            evidence.evidenceId()
        );

        EvidenceVerificationResult result = verificationService.verify(
            evidence.evidenceId(),
            users.auditor()
        );
        assertFalse(result.valid());
        assertFalse(result.fileValid());
        assertFalse(result.eventsValid());
        assertTrue(result.issues().contains("FILE_HASH_MISMATCH"));
        assertTrue(result.issues().stream().anyMatch(issue -> issue.startsWith("EVENT_HASH_MISMATCH:")));
    }

    private void databaseRejectsWrongSequenceAndPreviousHash() throws Exception {
        EvidenceReceipt evidence = register(
            "sequence fixture".getBytes(java.nio.charset.StandardCharsets.UTF_8),
            users.registrar()
        );
        CustodyEventReceipt first = custodyService.record(
            evidence.evidenceId(),
            command(CustodyAction.RECEPCION, null, users.custodianOne(), users.registrar())
        );

        assertThrows(DataAccessException.class, () -> insertRawEvent(
            evidence.evidenceId(),
            "00000000-0000-4000-8000-000000000101",
            3,
            first.eventHash(),
            users.registrar()
        ));
        assertThrows(DataAccessException.class, () -> insertRawEvent(
            evidence.evidenceId(),
            "00000000-0000-4000-8000-000000000102",
            2,
            "f".repeat(64),
            users.registrar()
        ));
        assertEquals(1, countRowsForEvidence("custody_events", evidence.evidenceId()));
        assertEquals(1, jdbcTemplate.queryForObject(
            "SELECT custody_event_count FROM evidence WHERE evidence_id = ?",
            Integer.class,
            evidence.evidenceId()
        ));
    }

    private void storageAndDatabaseFailuresLeaveNoOrphanFilesOrRows() throws Exception {
        int evidenceCountBefore = countRows("evidence");
        long storedFilesBefore = countStorageFiles();
        assertThrows(EvidenceStorageException.class, () -> evidenceService.register(
            new EvidenceRegistrationRequest(
                "Partial stream",
                null,
                "partial.bin",
                "application/octet-stream",
                failingInputStream(),
                users.registrar()
            )
        ));
        assertEquals(storedFilesBefore, countStorageFiles());
        assertEquals(evidenceCountBefore, countRows("evidence"));

        jdbcTemplate.execute("""
            CREATE TRIGGER test_fail_evidence_insert
            BEFORE INSERT ON evidence
            WHEN NEW.name = 'database failure fixture'
            BEGIN
                SELECT RAISE(ABORT, 'intentional test failure');
            END
            """);
        try {
            assertThrows(DataAccessException.class, () -> evidenceService.register(
                new EvidenceRegistrationRequest(
                    "database failure fixture",
                    null,
                    "fixture.txt",
                    "text/plain",
                    new ByteArrayInputStream("complete file".getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                    users.registrar()
                )
            ));
        } finally {
            jdbcTemplate.execute("DROP TRIGGER test_fail_evidence_insert");
        }
        assertEquals(storedFilesBefore, countStorageFiles());
        assertEquals(evidenceCountBefore, countRows("evidence"));
    }

    private EvidenceReceipt register(byte[] content, String registeredBy) {
        return evidenceService.register(new EvidenceRegistrationRequest(
            "Evidencia ficticia",
            "Datos exclusivamente de prueba",
            "fixture.bin",
            "application/octet-stream",
            new ByteArrayInputStream(content),
            registeredBy
        ));
    }

    private CustodyEventCommand command(
        CustodyAction action,
        String deliveredBy,
        String receivedBy,
        String recordedBy
    ) {
        return new CustodyEventCommand(
            action,
            "Motivo ficticio de prueba",
            deliveredBy,
            receivedBy,
            Instant.parse("2026-04-02T12:00:00.000Z"),
            recordedBy
        );
    }

    private void insertRawEvent(
        String evidenceId,
        String eventId,
        int sequence,
        String previousHash,
        String recordedBy
    ) {
        jdbcTemplate.update(
            """
                INSERT INTO custody_events (
                    event_id, evidence_id, sequence_no, action, reason,
                    delivered_by_user_id, delivered_by_name_snapshot,
                    received_by_user_id, received_by_name_snapshot,
                    recorded_by_user_id, occurred_at, recorded_at,
                    canonical_version, previous_event_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, ?, ?, ?, 1, ?, ?)
                """,
            eventId,
            evidenceId,
            sequence,
            "REVISION",
            "Intento de inserción inválido",
            recordedBy,
            "2026-04-02T12:00:00.000Z",
            "2026-04-02T12:00:01.000Z",
            previousHash,
            "e".repeat(64)
        );
    }

    private String createUser(String fullName, String role) {
        String userId = UUID.randomUUID().toString();
        jdbcTemplate.update(
            """
                INSERT INTO users (
                    user_id, username, full_name, email, password_hash,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
                """,
            userId,
            userId,
            fullName,
            userId + "@example.test",
            "test-only-password-hash",
            "2026-01-01T00:00:00.000Z",
            "2026-01-01T00:00:00.000Z"
        );
        if (role != null) {
            jdbcTemplate.update(
                "INSERT INTO user_roles (user_id, role_code) VALUES (?, ?)",
                userId,
                role
            );
        }
        return userId;
    }

    private int countRows(String table) {
        return jdbcTemplate.queryForObject("SELECT COUNT(*) FROM " + table, Integer.class);
    }

    private int countRowsForEvidence(String table, String evidenceId) {
        return jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM " + table + " WHERE evidence_id = ?",
            Integer.class,
            evidenceId
        );
    }

    private long countStorageFiles() throws IOException {
        if (!Files.isDirectory(STORAGE_ROOT)) {
            return 0;
        }
        try (Stream<Path> files = Files.list(STORAGE_ROOT)) {
            return files.count();
        }
    }

    private static InputStream failingInputStream() {
        return new InputStream() {
            private final byte[] prefix = "partial".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            private int index;

            @Override
            public int read() throws IOException {
                if (index == prefix.length) {
                    throw new IOException("fixture read failure");
                }
                return prefix[index++];
            }
        };
    }

    private static String sha256(byte[] content) throws NoSuchAlgorithmException {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
    }

    private static Path createTempDirectory() {
        try {
            Path targetDirectory = Path.of("target");
            Files.createDirectories(targetDirectory);
            Path directory = Files.createTempDirectory(targetDirectory, "sust-forensic-core-test-");
            ForensicAuditTestSupport.createLogFile(directory.resolve("cadena.log"));
            return directory;
        } catch (IOException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    private static Path compileAuditHelper() {
        try {
            return ForensicAuditTestSupport.compileHelper(TEMP_ROOT);
        } catch (IOException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    private record TestUsers(
        String registrar,
        String custodianOne,
        String custodianTwo,
        String auditor,
        String administrator,
        String noRole
    ) {
    }
}
