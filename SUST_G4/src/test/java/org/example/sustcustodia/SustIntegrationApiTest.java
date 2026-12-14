package org.example.sustcustodia;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.example.sustcustodia.evidence.EvidenceRegistrationRequest;
import org.example.sustcustodia.evidence.EvidenceService;
import org.example.sustcustodia.persistence.UserAccountRepository;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

@SpringBootTest
@AutoConfigureMockMvc
class SustIntegrationApiTest {

    private static final String FAKE_API_KEY = "fake-integration-key-never-production";
    private static final String ADMIN_USERNAME = TestSecurityProperties.BOOTSTRAP_USERNAME;
    private static final String ADMIN_PASSWORD = TestSecurityProperties.BOOTSTRAP_PASSWORD;
    private static final String REGISTRAR_PASSWORD = "Integration-test-registrar-1!";
    private static final String AUDITOR_PASSWORD = "Integration-test-auditor-1!";
    private static final UUID KNOWN_TRACKING_UUID = UUID.fromString("60000000-0000-4000-8000-000000000001");
    private static final Path TEMP_ROOT = createTempDirectory();
    private static final Path DATABASE_FILE = TEMP_ROOT.resolve("sust-integration.db");
    private static final Path STORAGE_ROOT = TEMP_ROOT.resolve("evidence");
    private static final Path AUDIT_LOG_FILE = TEMP_ROOT.resolve("cadena.log");
    private static final Path AUDIT_HELPER = compileAuditHelper();
    private static final FakeSustServer FAKE_SUST = startFakeServer();

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private UserAccountRepository userAccountRepository;

    @Autowired
    private EvidenceService evidenceService;

    @Autowired
    private ObjectMapper objectMapper;

    private String adminId;
    private String registrarId;
    private String auditorId;

    @DynamicPropertySource
    static void configureTemporaryIntegration(DynamicPropertyRegistry registry) {
        registry.add("SUST_DB_PATH", () -> DATABASE_FILE.toString());
        registry.add("sust.storage.root", () -> STORAGE_ROOT.toString());
        registry.add("sust.audit.log-path", () -> AUDIT_LOG_FILE.toString());
        registry.add("sust.audit.helper-path", () -> AUDIT_HELPER.toString());
        registry.add("sust.integration.base-url", FAKE_SUST::baseUrl);
        registry.add("sust.integration.api-key", () -> FAKE_API_KEY);
        registry.add("sust.integration.connect-timeout", () -> "PT2S");
        registry.add("sust.integration.read-timeout", () -> "PT0.5S");
        TestSecurityProperties.register(registry);
    }

    @BeforeEach
    void createIntegrationTestAccounts() {
        adminId = userAccountRepository.findIdentityByUsername(ADMIN_USERNAME).orElseThrow().userId();
        registrarId = createUser("Integration Registrar", "integration-registrar", REGISTRAR_PASSWORD, "REGISTRADOR");
        auditorId = createUser("Integration Auditor", "integration-auditor", AUDITOR_PASSWORD, "AUDITOR");
    }

    @AfterAll
    static void closeFakeServerAndRemoveTemporaryFiles() throws IOException {
        FAKE_SUST.close();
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
    void remoteQueriesLocalLinksExplicitWritesAndIdempotency() throws Exception {
        String adminToken = login(ADMIN_USERNAME, ADMIN_PASSWORD);
        String registrarToken = login("integration-registrar", REGISTRAR_PASSWORD);
        String auditorToken = login("integration-auditor", AUDITOR_PASSWORD);

        assertRemoteConfigurationIsSanitizedAndLogged(registrarToken);
        assertTrackingQueriesAndFailures(registrarToken);
        assertLocalEvidenceLinkage(registrarToken, adminToken);
        assertExplicitWritesUseIdempotencyAndRemoteUuid(adminToken, registrarToken, auditorToken);
        assertAuditRoleCanReadOperation(auditorToken);
    }

    private void assertRemoteConfigurationIsSanitizedAndLogged(String registrarToken) throws Exception {
        int postsBefore = FAKE_SUST.postCount();
        MvcResult result = mockMvc.perform(get("/api/sust/configuracion").with(bearer(registrarToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.flows[0].name").value("Flujo ficticio"))
            .andExpect(jsonPath("$.data.apiKey").doesNotExist())
            .andExpect(jsonPath("$.data['X-API-Key']").doesNotExist())
            .andReturn();

        String responseBody = result.getResponse().getContentAsString();
        assertFalse(responseBody.contains(FAKE_API_KEY));
        assertEquals(postsBefore, FAKE_SUST.postCount(), "GET configuración no debe emitir POST remoto");
        assertEquals("SUCCEEDED", jdbcTemplate.queryForObject(
            "SELECT status FROM sust_operations WHERE operation_id = ?",
            String.class,
            objectMapper.readTree(responseBody).path("operationId").asText()
        ));
        assertEquals(FAKE_API_KEY, FAKE_SUST.lastApiKey());
    }

    private void assertTrackingQueriesAndFailures(String registrarToken) throws Exception {
        int postsBefore = FAKE_SUST.postCount();
        MvcResult trackingResult = mockMvc.perform(
                get("/api/sust/seguimientos/TRACK-100").with(bearer(registrarToken))
            )
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.data.code").value("TRACK-100"))
            .andExpect(jsonPath("$.data.idTracking").doesNotExist())
            .andReturn();
        String operationId = objectMapper.readTree(trackingResult.getResponse().getContentAsByteArray())
            .path("operationId").asText();
        String localTrackingId = jdbcTemplate.queryForObject(
            "SELECT local_tracking_id FROM sust_tracking WHERE public_code = ?",
            String.class,
            "TRACK-100"
        );
        assertNull(jdbcTemplate.queryForObject(
            "SELECT sust_tracking_uuid FROM sust_tracking WHERE local_tracking_id = ?",
            String.class,
            localTrackingId
        ));
        assertEquals("SUCCEEDED", jdbcTemplate.queryForObject(
            "SELECT status FROM sust_operations WHERE operation_id = ?",
            String.class,
            operationId
        ));

        assertEquals(1, jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM sust_tracking_integrity",
            Integer.class
        ), "La primera consulta debe registrar la huella inicial.");

        mockMvc.perform(get("/api/sust/seguimientos/TRACK-100").with(bearer(registrarToken)))
            .andExpect(status().isOk());

        assertEquals(1, jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM sust_tracking_integrity",
            Integer.class
        ), "Una consulta con el mismo historial no debe duplicar la observación.");

        assertEquals(64, jdbcTemplate.queryForObject(
            "SELECT length(history_sha256) FROM sust_tracking_integrity LIMIT 1",
            Integer.class
        ));

        mockMvc.perform(get("/api/sust/seguimientos/missing").with(bearer(registrarToken)))
            .andExpect(status().isNotFound());
        mockMvc.perform(get("/api/sust/seguimientos/unauthorized").with(bearer(registrarToken)))
            .andExpect(status().isBadGateway());
        mockMvc.perform(get("/api/sust/seguimientos/invalid-json").with(bearer(registrarToken)))
            .andExpect(status().isBadGateway());
        mockMvc.perform(get("/api/sust/seguimientos/timeout").with(bearer(registrarToken)))
            .andExpect(status().isGatewayTimeout());
        assertEquals(postsBefore, FAKE_SUST.postCount(), "Las consultas GET no deben enviar POST a SUST");
        assertTrue(jdbcTemplate.queryForObject(
            "SELECT last_consulted_at FROM sust_tracking WHERE local_tracking_id = ?",
            String.class,
            localTrackingId
        ) != null);
    }

    private void assertLocalEvidenceLinkage(String registrarToken, String adminToken) throws Exception {
        String evidenceId = createEvidence();
        mockMvc.perform(post("/api/sust/seguimientos/TRACK-100/evidencias")
                .with(bearer(registrarToken))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"evidenceIds\":[\"" + evidenceId + "\"]}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.publicCode").value("TRACK-100"))
            .andExpect(jsonPath("$.remoteEventRegistrationAvailable").value(false))
            .andExpect(jsonPath("$.visibleEvidenceIds[0]").value(evidenceId));

        mockMvc.perform(get("/api/sust/seguimientos/TRACK-100/vinculacion").with(bearer(registrarToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.lastConsultedAt").isNotEmpty())
            .andExpect(jsonPath("$.visibleEvidenceIds[0]").value(evidenceId));
        mockMvc.perform(post("/api/sust/seguimientos/TRACK-100/evidencias")
                .with(bearer(adminToken))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"evidenceIds\":[\"" + evidenceId + "\"]}"))
            .andExpect(status().isOk());
    }

    private void assertExplicitWritesUseIdempotencyAndRemoteUuid(
        String adminToken,
        String registrarToken,
        String auditorToken
    ) throws Exception {
        int postsBefore = FAKE_SUST.postCount();
        mockMvc.perform(post("/api/sust/seguimientos")
                .with(bearer(registrarToken))
                .header("Idempotency-Key", "forbidden-create")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"fixture\":\"unauthorized\"}"))
            .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/sust/seguimientos")
                .with(bearer(auditorToken))
                .header("Idempotency-Key", "auditor-create")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"fixture\":\"auditor\"}"))
            .andExpect(status().isForbidden());
        assertEquals(postsBefore, FAKE_SUST.postCount());

        MvcResult createResult = mockMvc.perform(post("/api/sust/seguimientos")
                .with(bearer(adminToken))
                .header("Idempotency-Key", "create-fixture-001")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"title\":\"Seguimiento ficticio\"}"))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.status").value("SUCCEEDED"))
            .andExpect(jsonPath("$.responseSummary.created").value(true))
            .andReturn();
        String operationId = objectMapper.readTree(createResult.getResponse().getContentAsByteArray())
            .path("operationId").asText();
        assertEquals(postsBefore + 1, FAKE_SUST.postCount());
        assertEquals("create-fixture-001", FAKE_SUST.lastIdempotencyKey());

        mockMvc.perform(post("/api/sust/seguimientos")
                .with(bearer(adminToken))
                .header("Idempotency-Key", "create-fixture-001")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"title\":\"Seguimiento ficticio\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.replayed").value(true));
        mockMvc.perform(post("/api/sust/seguimientos")
                .with(bearer(adminToken))
                .header("Idempotency-Key", "create-fixture-001")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"title\":\"cambio de payload\"}"))
            .andExpect(status().isConflict());
        assertEquals(postsBefore + 1, FAKE_SUST.postCount(), "Clave repetida no debe repetir el POST remoto");

        mockMvc.perform(post("/api/sust/seguimientos/TRACK-100/eventos")
                .with(bearer(adminToken))
                .header("Idempotency-Key", "event-without-id")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"action\":\"REVISION\"}"))
            .andExpect(status().isConflict());
        assertEquals(postsBefore + 1, FAKE_SUST.postCount(), "No se envía evento si falta idTracking");

        mockMvc.perform(put("/api/sust/seguimientos/TRACK-100/id-tracking")
                .with(bearer(adminToken))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"idTracking\":\"" + KNOWN_TRACKING_UUID + "\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.remoteEventRegistrationAvailable").value(true));
        mockMvc.perform(post("/api/sust/seguimientos/TRACK-100/eventos")
                .with(bearer(adminToken))
                .header("Idempotency-Key", "event-fixture-001")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"action\":\"REVISION\",\"note\":\"fixture\"}"))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.status").value("SUCCEEDED"));
        assertEquals("/api/v1/seguimientos/" + KNOWN_TRACKING_UUID + "/eventos", FAKE_SUST.lastPostPath());
        assertEquals("event-fixture-001", FAKE_SUST.lastIdempotencyKey());
        assertEquals(postsBefore + 2, FAKE_SUST.postCount());
        mockMvc.perform(post("/api/sust/seguimientos/TRACK-100/eventos")
                .with(bearer(adminToken))
                .header("Idempotency-Key", "event-fixture-001")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"note\":\"fixture\",\"action\":\"REVISION\"}"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.replayed").value(true));
        assertEquals(postsBefore + 2, FAKE_SUST.postCount());

        mockMvc.perform(post("/api/sust/seguimientos")
                .with(bearer(adminToken))
                .header("Idempotency-Key", "create-timeout-001")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"simulate\":\"timeout\"}"))
            .andExpect(status().isGatewayTimeout());
        assertEquals("UNKNOWN", jdbcTemplate.queryForObject(
            "SELECT status FROM sust_operations WHERE idempotency_key = ?",
            String.class,
            "create-timeout-001"
        ));
        int afterTimeoutPost = FAKE_SUST.postCount();
        mockMvc.perform(post("/api/sust/seguimientos")
                .with(bearer(adminToken))
                .header("Idempotency-Key", "create-timeout-001")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"simulate\":\"timeout\"}"))
            .andExpect(status().isConflict());
        assertEquals(afterTimeoutPost, FAKE_SUST.postCount(), "Un resultado UNKNOWN no se reenvía automáticamente");

        mockMvc.perform(get("/api/sust/operaciones/{id}", operationId).with(bearer(adminToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.operationType").value("POST_SEGUIMIENTO"));

        mockMvc.perform(get("/v3/api-docs"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.paths['/api/sust/configuracion'].get").exists())
            .andExpect(jsonPath("$.paths['/api/sust/seguimientos/{code}/eventos'].post.responses.409").exists())
            .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.type").value("http"));
    }

    private void assertAuditRoleCanReadOperation(String auditorToken) throws Exception {
        String operationId = jdbcTemplate.queryForObject(
            """
                SELECT operation_id FROM sust_operations
                WHERE operation_type = 'GET_CONFIGURACION'
                ORDER BY created_at LIMIT 1
                """,
            String.class
        );
        mockMvc.perform(get("/api/sust/operaciones/{id}", operationId).with(bearer(auditorToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("SUCCEEDED"));
        assertFalse(FAKE_SUST.lastApiKey().isBlank());
        assertEquals(0, jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM sust_operations WHERE operation_type = 'POST_EVENTO' AND local_tracking_id IS NULL",
            Integer.class
        ));
    }

    private String createEvidence() {
        return evidenceService.register(new EvidenceRegistrationRequest(
            "Evidencia SUST ficticia",
            "Fixture de integración",
            "fixture.txt",
            "text/plain",
            new ByteArrayInputStream("contenido de prueba".getBytes(StandardCharsets.UTF_8)),
            registrarId
        )).evidenceId();
    }

    private String login(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsBytes(new LoginBody(username, password))))
            .andExpect(status().isOk())
            .andReturn();
        JsonNode response = objectMapper.readTree(result.getResponse().getContentAsByteArray());
        return response.path("accessToken").asText();
    }

    private String createUser(String fullName, String username, String password, String role) {
        String userId = UUID.randomUUID().toString();
        String timestamp = Instant.now().toString();
        jdbcTemplate.update(
            """
                INSERT INTO users (
                    user_id, username, full_name, email, password_hash,
                    status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, 'ACTIVE', ?, ?)
                """,
            userId,
            username,
            fullName,
            userId + "@example.test",
            passwordEncoder.encode(password),
            timestamp,
            timestamp
        );
        jdbcTemplate.update(
            "INSERT INTO user_roles (user_id, role_code) VALUES (?, ?)",
            userId,
            role
        );
        return userId;
    }

    private RequestPostProcessor bearer(String token) {
        return request -> {
            request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token);
            return request;
        };
    }

    private static FakeSustServer startFakeServer() {
        try {
            return new FakeSustServer();
        } catch (IOException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    private static Path createTempDirectory() {
        try {
            Path targetDirectory = Path.of("target");
            Files.createDirectories(targetDirectory);
            Path directory = Files.createTempDirectory(targetDirectory, "sust-integration-test-");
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

    private record LoginBody(String username, String password) {
    }

    private static final class FakeSustServer implements AutoCloseable {

        private final HttpServer server;
        private final ExecutorService executor = Executors.newCachedThreadPool();
        private volatile int postCount;
        private volatile String lastPostPath;
        private volatile String lastIdempotencyKey;
        private volatile String lastApiKey;
        private volatile String lastPostBody;

        private FakeSustServer() throws IOException {
            server = HttpServer.create(
                new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0),
                0
            );
            server.createContext("/api/v1", this::handle);
            server.setExecutor(executor);
            server.start();
        }

        private String baseUrl() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        private int postCount() {
            return postCount;
        }

        private String lastPostPath() {
            return lastPostPath;
        }

        private String lastIdempotencyKey() {
            return lastIdempotencyKey;
        }

        private String lastApiKey() {
            return lastApiKey;
        }

        private void handle(HttpExchange exchange) throws IOException {
            lastApiKey = exchange.getRequestHeaders().getFirst("X-API-Key");
            if (!FAKE_API_KEY.equals(lastApiKey)) {
                send(exchange, 401, "{\"message\":\"unauthorized fixture\"}");
                return;
            }
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if ("GET".equals(method) && "/api/v1/configuracion".equals(path)) {
                send(exchange, 200,
                    "{\"flows\":[{\"name\":\"Flujo ficticio\"}],"
                        + "\"apiKey\":\"private-fixture-value\","
                        + "\"X-API-Key\":\"" + FAKE_API_KEY + "\","
                        + "\"note\":\"contains-" + FAKE_API_KEY + "\"}");
                return;
            }
            if ("GET".equals(method) && path.startsWith("/api/v1/seguimientos/")) {
                String code = path.substring("/api/v1/seguimientos/".length());
                if ("missing".equals(code)) {
                    send(exchange, 404, "{\"message\":\"not found\"}");
                } else if ("unauthorized".equals(code)) {
                    send(exchange, 401, "{\"message\":\"unauthorized\"}");
                } else if ("invalid-json".equals(code)) {
                    send(exchange, 200, "{invalid json");
                } else if ("timeout".equals(code)) {
                    try {
                        Thread.sleep(1500);
                        send(exchange, 200, "{\"code\":\"timeout\"}");
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    } catch (IOException ignored) {
                        return;
                    }
                } else {
                    send(exchange, 200,
                        "{\"code\":\"" + code + "\",\"history\":[],"
                            + "\"idTracking\":\"60000000-0000-4000-8000-000000000099\"}");
                }
                return;
            }
            if ("POST".equals(method)) {
                postCount++;
                lastPostPath = path;
                lastIdempotencyKey = exchange.getRequestHeaders().getFirst("Idempotency-Key");
                lastPostBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                if ("/api/v1/seguimientos".equals(path)) {
                    if (lastPostBody.contains("\"simulate\":\"timeout\"")) {
                        try {
                            Thread.sleep(1500);
                            send(exchange, 201, "{\"created\":true}");
                        } catch (InterruptedException exception) {
                            Thread.currentThread().interrupt();
                        } catch (IOException ignored) {
                            return;
                        }
                        return;
                    }
                    send(exchange, 201,
                        "{\"created\":true,\"code\":\"TRACK-CREATED\","
                            + "\"idTracking\":\"" + KNOWN_TRACKING_UUID + "\"}");
                } else if (path.endsWith("/eventos")) {
                    send(exchange, 201, "{\"eventRegistered\":true}");
                } else {
                    send(exchange, 404, "{\"message\":\"unknown route\"}");
                }
                return;
            }
            send(exchange, 404, "{\"message\":\"unknown route\"}");
        }

        private void send(HttpExchange exchange, int status, String body) throws IOException {
            byte[] content = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
            exchange.sendResponseHeaders(status, content.length);
            try (var output = exchange.getResponseBody()) {
                output.write(content);
            }
        }

        @Override
        public void close() {
            server.stop(0);
            executor.shutdownNow();
        }
    }
}
