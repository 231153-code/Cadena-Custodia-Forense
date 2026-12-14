package org.example.sustcustodia;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.example.sustcustodia.audit.ForensicAuditVerificationResult;
import org.example.sustcustodia.audit.ForensicAuditVerificationService;
import org.example.sustcustodia.custody.CustodyAction;
import org.example.sustcustodia.custody.CustodyEventCommand;
import org.example.sustcustodia.custody.CustodyService;
import org.example.sustcustodia.evidence.EvidenceRegistrationRequest;
import org.example.sustcustodia.evidence.EvidenceService;
import org.example.sustcustodia.evidence.EvidenceReceipt;
import org.example.sustcustodia.exception.ForensicAuditWriteException;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Assumptions;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class ForensicAuditApiTest {

    private static final Path TEMP_ROOT = createTemporaryDirectory();
    private static final Path DATABASE_FILE = TEMP_ROOT.resolve("forensic-audit.db");
    private static final Path STORAGE_ROOT = TEMP_ROOT.resolve("evidence");
    private static final Path AUDIT_LOG_FILE = TEMP_ROOT.resolve("cadena.log");
    private static final Path AUDIT_HELPER = compileAuditHelper();

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private EvidenceService evidenceService;

    @Autowired
    private CustodyService custodyService;

    @Autowired
    private ForensicAuditVerificationService verificationService;

    @Autowired
    private ObjectMapper objectMapper;

    private String administratorId;
    private String auditorId;
    private String registrarId;
    private String custodianId;
    private String secondCustodianId;

    @DynamicPropertySource
    static void configureTemporaryPaths(DynamicPropertyRegistry registry) {
        registry.add("SUST_DB_PATH", () -> DATABASE_FILE.toString());
        registry.add("sust.storage.root", () -> STORAGE_ROOT.toString());
        registry.add("sust.audit.log-path", () -> AUDIT_LOG_FILE.toString());
        registry.add("sust.audit.helper-path", () -> AUDIT_HELPER.toString());
        TestSecurityProperties.register(registry);
    }

    @BeforeEach
    void createUsersAndAuditedOperations() {
        administratorId = createUser("Audit Administrator", "ADMINISTRADOR");
        auditorId = createUser("Audit Auditor", "AUDITOR");
        registrarId = createUser("Audit Registrar", "REGISTRADOR");
        custodianId = createUser("Audit Custodian", "CUSTODIO");
        secondCustodianId = createUser("Second Audit Custodian", "CUSTODIO");

        EvidenceReceipt evidence = evidenceService.register(new EvidenceRegistrationRequest(
            "Audit fixture",
            "Fictitious test evidence",
            "audit-fixture.bin",
            "application/octet-stream",
            new ByteArrayInputStream("temporary audit data".getBytes(StandardCharsets.UTF_8)),
            registrarId
        ));
        custodyService.record(
            evidence.evidenceId(),
            new CustodyEventCommand(
                CustodyAction.RECEPCION,
                "Test-only evidence receipt",
                null,
                custodianId,
                Instant.parse("2026-06-02T10:00:00Z"),
                registrarId
            )
        );
        custodyService.record(
            evidence.evidenceId(),
            new CustodyEventCommand(
                CustodyAction.TRANSFERENCIA,
                "Test-only evidence transfer",
                custodianId,
                secondCustodianId,
                Instant.parse("2026-06-02T11:00:00Z"),
                registrarId
            )
        );
        custodyService.record(
            evidence.evidenceId(),
            new CustodyEventCommand(
                CustodyAction.ENTREGA,
                "Test-only evidence delivery",
                secondCustodianId,
                null,
                Instant.parse("2026-06-02T12:00:00Z"),
                registrarId
            )
        );
    }

    @AfterAll
    static void removeTemporaryFiles() throws IOException {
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
    void verifiesAppendOnlyChainAndRequiresAdministratorOrAuditor() throws Exception {
        mockMvc.perform(get("/api/auditoria/verificar"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/auditoria/verificar")
                .with(jwt().jwt(token -> token.subject(registrarId))
                    .authorities(new SimpleGrantedAuthority("ROLE_REGISTRADOR"))))
            .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/auditoria/verificar")
                .with(jwt().jwt(token -> token.subject(administratorId))
                    .authorities(new SimpleGrantedAuthority("ROLE_ADMINISTRADOR"))))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.valid").value(true))
            .andExpect(jsonPath("$.recordsExamined").value(4))
            .andExpect(jsonPath("$.findings").isEmpty());
        mockMvc.perform(get("/api/auditoria/verificar")
                .with(jwt().jwt(token -> token.subject(auditorId))
                    .authorities(new SimpleGrantedAuthority("ROLE_AUDITOR"))))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.valid").value(true));

        List<String> originalLines = Files.readAllLines(AUDIT_LOG_FILE, StandardCharsets.UTF_8);
        assertEquals(4, originalLines.size());
        JsonNode firstRecord = objectMapper.readTree(originalLines.get(0));
        JsonNode secondRecord = objectMapper.readTree(originalLines.get(1));
        JsonNode thirdRecord = objectMapper.readTree(originalLines.get(2));
        JsonNode fourthRecord = objectMapper.readTree(originalLines.get(3));
        assertEquals("1", firstRecord.path("sequence").asText());
        assertEquals("2", secondRecord.path("sequence").asText());
        assertEquals("EVIDENCE_REGISTERED", firstRecord.path("operationType").asText());
        assertEquals("CUSTODY_RECEIVED", secondRecord.path("operationType").asText());
        assertEquals("CUSTODY_TRANSFERRED", thirdRecord.path("operationType").asText());
        assertEquals("CUSTODY_DELIVERED", fourthRecord.path("operationType").asText());
        assertEquals(firstRecord.path("recordHash").asText(), secondRecord.path("previousHash").asText());
        assertEquals(secondRecord.path("recordHash").asText(), thirdRecord.path("previousHash").asText());
        assertEquals(thirdRecord.path("recordHash").asText(), fourthRecord.path("previousHash").asText());
        assertTrue(fourthRecord.path("recordHash").asText().matches("[0-9a-f]{64}"));

        ObjectNode altered = (ObjectNode) firstRecord;
        altered.put("sourceHash", "f".repeat(64));
        Files.writeString(
            AUDIT_LOG_FILE,
            objectMapper.writeValueAsString(altered) + "\n" + originalLines.get(1) + "\n",
            StandardCharsets.UTF_8
        );
        ForensicAuditVerificationResult modified = verificationService.verify(auditorId);
        assertFalse(modified.valid());
        assertTrue(modified.findings().contains("RECORD_HASH_MISMATCH"));
        assertTrue(modified.findings().contains("SQLITE_LOG_MISMATCH"));

        Files.writeString(
            AUDIT_LOG_FILE,
            originalLines.get(0) + "\n" + originalLines.get(2) + "\n" + originalLines.get(3) + "\n",
            StandardCharsets.UTF_8
        );
        ForensicAuditVerificationResult deleted = verificationService.verify(auditorId);
        assertFalse(deleted.valid());
        assertTrue(deleted.findings().contains("SEQUENCE_MISMATCH"));
        assertTrue(deleted.findings().contains("PREVIOUS_HASH_MISMATCH"));
        assertTrue(deleted.findings().contains("SQLITE_OPERATION_MISSING_IN_LOG"));

        ObjectNode alteredPrevious = (ObjectNode) secondRecord;
        alteredPrevious.put("previousHash", "a".repeat(64));
        Files.writeString(
            AUDIT_LOG_FILE,
            originalLines.get(0) + "\n"
                + objectMapper.writeValueAsString(secondRecord) + "\n"
                + originalLines.get(2) + "\n"
                + originalLines.get(3) + "\n",
            StandardCharsets.UTF_8
        );
        ForensicAuditVerificationResult previousHashChanged = verificationService.verify(auditorId);
        assertFalse(previousHashChanged.valid());
        assertTrue(previousHashChanged.findings().contains("PREVIOUS_HASH_MISMATCH"));
        assertTrue(previousHashChanged.findings().contains("RECORD_HASH_MISMATCH"));

        Files.writeString(
            AUDIT_LOG_FILE,
            String.join("\n", originalLines) + "\n",
            StandardCharsets.UTF_8
        );
        if (System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("linux")) {
            Files.setPosixFilePermissions(AUDIT_LOG_FILE, Set.of(PosixFilePermission.OWNER_READ));
        } else {
            Assumptions.assumeTrue(
                AUDIT_LOG_FILE.toFile().setReadOnly(),
                "No se pudo simular un archivo de auditoría no escribible."
            );
        }
        try {
            assertThrows(ForensicAuditWriteException.class, () -> evidenceService.register(
                new EvidenceRegistrationRequest(
                    "Committed without external audit",
                    "Failure consistency fixture",
                    "failure-fixture.bin",
                    "application/octet-stream",
                    new ByteArrayInputStream("fixture".getBytes(StandardCharsets.UTF_8)),
                    registrarId
                )
            ));
        } finally {
            if (System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("linux")) {
                Files.setPosixFilePermissions(AUDIT_LOG_FILE, Set.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE
                ));
            } else {
                AUDIT_LOG_FILE.toFile().setWritable(true, true);
            }
        }
        assertEquals(1, jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM evidence WHERE name = ?",
            Integer.class,
            "Committed without external audit"
        ));
        ForensicAuditVerificationResult missingRecord = verificationService.verify(auditorId);
        assertFalse(missingRecord.valid());
        assertTrue(missingRecord.findings().contains("SQLITE_OPERATION_MISSING_IN_LOG"));
    }

    private String createUser(String fullName, String role) {
        String id = UUID.randomUUID().toString();
        jdbcTemplate.update(
            """
                INSERT INTO users (
                    user_id, username, full_name, email, password_hash,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
                """,
            id,
            id,
            fullName,
            id + "@example.test",
            "unused-test-password-hash",
            "2026-01-01T00:00:00.000Z",
            "2026-01-01T00:00:00.000Z"
        );
        jdbcTemplate.update("INSERT INTO user_roles (user_id, role_code) VALUES (?, ?)", id, role);
        return id;
    }

    private static Path createTemporaryDirectory() {
        try {
            Path targetDirectory = Path.of("target");
            Files.createDirectories(targetDirectory);
            Path directory = Files.createTempDirectory(targetDirectory, "sust-forensic-audit-test-");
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
}
