package org.example.sustcustodia;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.example.sustcustodia.persistence.UserAccountRepository;
import org.example.sustcustodia.security.BootstrapCustodianInitializer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

@SpringBootTest
@AutoConfigureMockMvc
class ApiSecurityIntegrationTest {

    private static final Path TEMP_ROOT = createTempDirectory();
    private static final Path DATABASE_FILE = TEMP_ROOT.resolve("api-security.db");
    private static final Path STORAGE_ROOT = TEMP_ROOT.resolve("evidence");
    private static final Path AUDIT_LOG_FILE = TEMP_ROOT.resolve("cadena.log");
    private static final Path AUDIT_HELPER = compileAuditHelper();
    private static final String REGISTRAR_PASSWORD = "Registrar-test-password-1!";
    private static final String CUSTODIAN_PASSWORD = "Custodian-test-password-1!";
    private static final String AUDITOR_PASSWORD = "Auditor-test-password-1!";
    private static final String NO_ROLE_PASSWORD = "No-role-test-password-1!";
    private static final String BOOTSTRAP_CUSTODIAN_USERNAME = "bootstrap-http-custodian";
    private static final String BOOTSTRAP_CUSTODIAN_PASSWORD = "Test-only-custodian-password-9Y2!";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtEncoder jwtEncoder;

    @Autowired
    private UserAccountRepository userAccountRepository;

    @Autowired
    private BootstrapCustodianInitializer bootstrapCustodianInitializer;

    @Autowired
    private ObjectMapper objectMapper;

    private String adminId;
    private String registrarId;
    private String custodianOneId;
    private String custodianTwoId;
    private String auditorId;
    private String noRoleId;

    @DynamicPropertySource
    static void configureTemporaryPaths(DynamicPropertyRegistry registry) {
        registry.add("SUST_DB_PATH", () -> DATABASE_FILE.toString());
        registry.add("sust.storage.root", () -> STORAGE_ROOT.toString());
        registry.add("sust.audit.log-path", () -> AUDIT_LOG_FILE.toString());
        registry.add("sust.audit.helper-path", () -> AUDIT_HELPER.toString());
        registry.add("sust.api.max-upload-size-bytes", () -> 1024);
        registry.add("sust.security.cors.allowed-origins", () -> "http://localhost:3000");
        registry.add("FIRST_CUSTODIAN_USERNAME", () -> BOOTSTRAP_CUSTODIAN_USERNAME);
        registry.add("FIRST_CUSTODIAN_PASSWORD", () -> BOOTSTRAP_CUSTODIAN_PASSWORD);
        registry.add("FIRST_CUSTODIAN_FULL_NAME", () -> "Bootstrap Test Custodian");
        registry.add("FIRST_CUSTODIAN_EMAIL", () -> "bootstrap-custodian@example.test");
        TestSecurityProperties.register(registry);
    }

    @BeforeEach
    void createUsers() {
        adminId = userAccountRepository.findIdentityByUsername(TestSecurityProperties.BOOTSTRAP_USERNAME)
            .orElseThrow()
            .userId();
        registrarId = createUser("Registrar HTTP", "registrar-http", REGISTRAR_PASSWORD, "REGISTRADOR");
        custodianOneId = createUser("Custodio HTTP Uno", "custodian-http-one", CUSTODIAN_PASSWORD, "CUSTODIO");
        custodianTwoId = createUser("Custodio HTTP Dos", "custodian-http-two", CUSTODIAN_PASSWORD, "CUSTODIO");
        auditorId = createUser("Auditor HTTP", "auditor-http", AUDITOR_PASSWORD, "AUDITOR");
        noRoleId = createUser("Usuario sin rol HTTP", "no-role-http", NO_ROLE_PASSWORD, null);
    }

    @AfterAll
    static void removeTemporaryDatabaseAndFiles() throws IOException {
        if (Files.exists(TEMP_ROOT)) {
            java.util.List<Path> paths;
            try (Stream<Path> walk = Files.walk(TEMP_ROOT)) {
                paths = walk.sorted(java.util.Comparator.reverseOrder()).toList();
            }
            for (Path path : paths) {
                Files.deleteIfExists(path);
            }
        }
    }

    @Test
    void authenticationAuthorizationEvidenceCustodyAndOpenApi() throws Exception {
        assertBootstrapAdminIsBcryptAndCanLogin();
        assertBootstrapCustodianCreationAndDuplicateHandling();
        assertLoginAndJwtValidation();
        assertEvidenceRolesAndLifecycle();
        assertUploadValidation();
        assertCorsIsAllowlistOnly();
        mockMvc.perform(get("/v3/api-docs"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.paths['/api/auth/login']").exists())
            .andExpect(jsonPath("$.paths['/api/evidencias/{id}/eventos']").exists())
            .andExpect(jsonPath("$.paths['/api/auth/login'].post.responses.200").exists())
            .andExpect(jsonPath("$.paths['/api/evidencias'].post.responses.201").exists())
            .andExpect(jsonPath("$.paths['/api/evidencias/{id}/eventos'].post.responses.201").exists())
            .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.type").value("http"));
    }

    private void assertBootstrapCustodianCreationAndDuplicateHandling() {
        var custodian = userAccountRepository.findIdentityByUsername(BOOTSTRAP_CUSTODIAN_USERNAME)
            .orElseThrow();
        assertEquals(4, UUID.fromString(custodian.userId()).version());
        assertEquals(List.of("CUSTODIO"), custodian.roles());

        String passwordHash = jdbcTemplate.queryForObject(
            "SELECT password_hash FROM users WHERE user_id = ?",
            String.class,
            custodian.userId()
        );
        assertTrue(passwordHash.startsWith("$2"));
        assertNotEquals(BOOTSTRAP_CUSTODIAN_PASSWORD, passwordHash);
        assertTrue(passwordEncoder.matches(BOOTSTRAP_CUSTODIAN_PASSWORD, passwordHash));

        jdbcTemplate.update(
            "INSERT INTO user_roles (user_id, role_code) VALUES (?, 'AUDITOR')",
            custodian.userId()
        );
        List<String> rolesBeforeDuplicateRun = userAccountRepository
            .findIdentityByUsername(BOOTSTRAP_CUSTODIAN_USERNAME)
            .orElseThrow()
            .roles();

        bootstrapCustodianInitializer.run(new DefaultApplicationArguments());

        Integer matchingUsers = jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM users WHERE username = ? COLLATE NOCASE",
            Integer.class,
            BOOTSTRAP_CUSTODIAN_USERNAME
        );
        assertEquals(1, matchingUsers);
        assertEquals(
            rolesBeforeDuplicateRun,
            userAccountRepository.findIdentityByUsername(BOOTSTRAP_CUSTODIAN_USERNAME)
                .orElseThrow()
                .roles()
        );
    }

    private void assertBootstrapAdminIsBcryptAndCanLogin() throws Exception {
        String passwordHash = jdbcTemplate.queryForObject(
            "SELECT password_hash FROM users WHERE user_id = ?",
            String.class,
            adminId
        );
        assertTrue(passwordHash.startsWith("$2"));
        assertNotEquals(TestSecurityProperties.BOOTSTRAP_PASSWORD, passwordHash);
        assertTrue(passwordEncoder.matches(TestSecurityProperties.BOOTSTRAP_PASSWORD, passwordHash));

        JsonNode response = login(
            TestSecurityProperties.BOOTSTRAP_USERNAME,
            TestSecurityProperties.BOOTSTRAP_PASSWORD,
            200
        );
        assertTrue(response.path("accessToken").asText().split("\\.").length == 3);
        assertTrue(response.path("expiresIn").asLong() > 0);
    }

    private void assertLoginAndJwtValidation() throws Exception {
        login("registrar-http", "wrong-password", 401);
        String registrarToken = login("registrar-http", REGISTRAR_PASSWORD, 200)
            .path("accessToken").asText();
        mockMvc.perform(get("/api/auth/me").with(bearer(registrarToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.userId").value(registrarId))
            .andExpect(jsonPath("$.roles[0]").value("REGISTRADOR"))
            .andExpect(jsonPath("$.passwordHash").doesNotExist())
            .andExpect(jsonPath("$.password_hash").doesNotExist());

        mockMvc.perform(get("/api/evidencias"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/auth/me").header(HttpHeaders.AUTHORIZATION, "Bearer invalid.token.value"))
            .andExpect(status().isUnauthorized())
            .andExpect(jsonPath("$.error").value("No autenticado"))
            .andExpect(jsonPath("$.status").value(401));
        mockMvc.perform(get("/api/auth/me").with(bearer(expiredToken())))
            .andExpect(status().isUnauthorized());
    }

    private void assertEvidenceRolesAndLifecycle() throws Exception {
        String adminToken = login(
            TestSecurityProperties.BOOTSTRAP_USERNAME,
            TestSecurityProperties.BOOTSTRAP_PASSWORD,
            200
        ).path("accessToken").asText();
        String registrarToken = login("registrar-http", REGISTRAR_PASSWORD, 200)
            .path("accessToken").asText();
        String custodianToken = login("custodian-http-one", CUSTODIAN_PASSWORD, 200)
            .path("accessToken").asText();
        String auditorToken = login("auditor-http", AUDITOR_PASSWORD, 200)
            .path("accessToken").asText();
        String noRoleToken = login("no-role-http", NO_ROLE_PASSWORD, 200)
            .path("accessToken").asText();

        MockMultipartFile file = pdfFile("evidence.pdf", "%PDF-1.7\nfictitious evidence\n");
        String evidenceId = createEvidence(registrarToken, "Registrar-owned evidence", file);

        MockMultipartFile adminFile = pdfFile("admin.pdf", "%PDF-1.7\nadmin evidence\n");
        String adminEvidenceId = createEvidence(adminToken, "Admin-owned evidence", adminFile);

        mockMvc.perform(get("/api/evidencias/no-es-uuid").with(bearer(registrarToken)))
            .andExpect(status().isBadRequest());
        mockMvc.perform(multipart("/api/evidencias")
                .file(pdfFile("custodian.pdf", "%PDF-1.7\nnot allowed\n"))
                .param("name", "Custodian cannot register")
                .with(bearer(custodianToken)))
            .andExpect(status().isForbidden());
        mockMvc.perform(multipart("/api/evidencias")
                .file(pdfFile("auditor.pdf", "%PDF-1.7\nnot allowed\n"))
                .param("name", "Auditor cannot register")
                .with(bearer(auditorToken)))
            .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/evidencias").with(bearer(registrarToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.totalElements").value(1))
            .andExpect(jsonPath("$.items[0].evidenceId").value(evidenceId));
        mockMvc.perform(get("/api/evidencias").with(bearer(adminToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.totalElements").value(2));
        mockMvc.perform(get("/api/evidencias").with(bearer(auditorToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.totalElements").value(2));
        mockMvc.perform(get("/api/evidencias").with(bearer(noRoleToken)))
            .andExpect(status().isForbidden())
            .andExpect(jsonPath("$.error").value("Acceso denegado"));

        mockMvc.perform(get("/api/evidencias/{id}", evidenceId).with(bearer(registrarToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.storageKey").doesNotExist())
            .andExpect(jsonPath("$.contentHash").exists());
        mockMvc.perform(get("/api/evidencias/{id}", adminEvidenceId).with(bearer(registrarToken)))
            .andExpect(status().isForbidden());
        mockMvc.perform(get("/api/evidencias/{id}", evidenceId).with(bearer(custodianToken)))
            .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/evidencias/{id}/archivo", evidenceId).with(bearer(auditorToken)))
            .andExpect(status().isOk())
            .andExpect(header().string(HttpHeaders.CONTENT_DISPOSITION, org.hamcrest.Matchers.containsString("evidence.pdf")))
            .andExpect(content().string(org.hamcrest.Matchers.containsString("fictitious evidence")));
        mockMvc.perform(get("/api/evidencias/{id}/archivo", evidenceId).with(bearer(custodianToken)))
            .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/evidencias/{id}/verificar", evidenceId).with(bearer(auditorToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.valid").value(true));
        mockMvc.perform(get("/api/evidencias/{id}/verificar", evidenceId).with(bearer(registrarToken)))
            .andExpect(status().isForbidden());

        String adminReceiveBody = objectMapper.writeValueAsString(new EventBody(
            "RECEPCION",
            "Recepción inicial por administrador",
            null,
            custodianTwoId,
            "2026-05-01T09:00:00Z"
        ));
        mockMvc.perform(post("/api/evidencias/{id}/eventos", adminEvidenceId)
                .with(bearer(adminToken))
                .contentType(MediaType.APPLICATION_JSON)
                .content(adminReceiveBody))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.sequence").value(1));

        mockMvc.perform(post("/api/evidencias/{id}/eventos", evidenceId)
                .with(bearer(registrarToken))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"action\":\"RECEPCION\",\"reason\":\" \",\"receivedByUserId\":\""
                    + custodianOneId + "\"}"))
            .andExpect(status().isBadRequest());

        ObjectNode receiveRequest = objectMapper.valueToTree(new EventBody(
            "RECEPCION",
            "Recepción inicial HTTP",
            null,
            custodianOneId,
            "2026-05-01T10:00:00Z"
        ));
        receiveRequest.put("recordedByUserId", adminId);
        String receiveBody = objectMapper.writeValueAsString(receiveRequest);
        mockMvc.perform(post("/api/evidencias/{id}/eventos", evidenceId)
                .with(bearer(registrarToken))
                .contentType(MediaType.APPLICATION_JSON)
                .content(receiveBody))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.sequence").value(1));

        mockMvc.perform(get("/api/evidencias/{id}", evidenceId).with(bearer(custodianToken)))
            .andExpect(status().isOk());
        String transferBody = objectMapper.writeValueAsString(new EventBody(
            "TRANSFERENCIA",
            "Transferencia entre custodios",
            custodianOneId,
            custodianTwoId,
            "2026-05-01T11:00:00Z"
        ));
        mockMvc.perform(post("/api/evidencias/{id}/eventos", evidenceId)
                .with(bearer(custodianToken))
                .contentType(MediaType.APPLICATION_JSON)
                .content(transferBody))
            .andExpect(status().isCreated())
            .andExpect(jsonPath("$.sequence").value(2));
        mockMvc.perform(post("/api/evidencias/{id}/eventos", evidenceId)
                .with(bearer(auditorToken))
                .contentType(MediaType.APPLICATION_JSON)
                .content(transferBody))
            .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/evidencias/{id}/eventos", evidenceId).with(bearer(custodianToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$[0].receivedByUserId").value(custodianOneId))
            .andExpect(jsonPath("$[0].receivedByNameSnapshot").value("Custodio HTTP Uno"))
            .andExpect(jsonPath("$[0].recordedByUserId").value(registrarId))
            .andExpect(jsonPath("$[1].previousEventHash").exists());
        mockMvc.perform(get("/api/evidencias/{id}/verificar", evidenceId).with(bearer(auditorToken)))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.valid").value(true))
            .andExpect(jsonPath("$.observedEventCount").value(2));

        mockMvc.perform(get("/api/evidencias").param("page", "-1").with(bearer(adminToken)))
            .andExpect(status().isBadRequest());
    }

    private void assertUploadValidation() throws Exception {
        String registrarToken = login("registrar-http", REGISTRAR_PASSWORD, 200)
            .path("accessToken").asText();
        mockMvc.perform(multipart("/api/evidencias")
                .file(new MockMultipartFile("file", "archive.zip", "application/zip", new byte[] {1, 2, 3}))
                .param("name", "Unsupported fixture")
                .with(bearer(registrarToken)))
            .andExpect(status().isUnsupportedMediaType());

        mockMvc.perform(multipart("/api/evidencias")
                .file(new MockMultipartFile("file", "image.png", "image/png", "%PDF-1.7".getBytes(StandardCharsets.US_ASCII)))
                .param("name", "Mismatched fixture")
                .with(bearer(registrarToken)))
            .andExpect(status().isUnsupportedMediaType());

        mockMvc.perform(multipart("/api/evidencias")
                .file(new MockMultipartFile(
                    "file",
                    "large.txt",
                    "text/plain",
                    "x".repeat(1025).getBytes(StandardCharsets.UTF_8)
                ))
                .param("name", "Oversized fixture")
                .with(bearer(registrarToken)))
            .andExpect(status().isPayloadTooLarge());

        mockMvc.perform(multipart("/api/evidencias")
                .file(new MockMultipartFile("file", "empty.txt", "text/plain", new byte[0]))
                .param("name", "Empty fixture")
                .with(bearer(registrarToken)))
            .andExpect(status().isBadRequest());
    }

    private void assertCorsIsAllowlistOnly() throws Exception {
        mockMvc.perform(options("/api/evidencias")
                .header("Origin", "http://localhost:3000")
                .header("Access-Control-Request-Method", "POST")
                .header("Access-Control-Request-Headers", "authorization,content-type"))
            .andExpect(status().isOk())
            .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"));
        mockMvc.perform(options("/api/evidencias")
                .header("Origin", "https://untrusted.example")
                .header("Access-Control-Request-Method", "POST"))
            .andExpect(status().isForbidden())
            .andExpect(header().doesNotExist("Access-Control-Allow-Origin"));
    }

    private JsonNode login(String username, String password, int expectedStatus) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsBytes(new LoginBody(username, password))))
            .andExpect(status().is(expectedStatus))
            .andReturn();
        if (expectedStatus != 200) {
            return objectMapper.createObjectNode();
        }
        return objectMapper.readTree(result.getResponse().getContentAsByteArray());
    }

    private String createEvidence(String token, String name, MockMultipartFile file) throws Exception {
        MvcResult result = mockMvc.perform(multipart("/api/evidencias")
                .file(file)
                .param("name", name)
                .param("description", "Fictitious HTTP test evidence")
                .with(bearer(token)))
            .andExpect(status().isCreated())
            .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsByteArray())
            .path("evidenceId")
            .asText();
    }

    private String expiredToken() {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
            .issuer("sust-cadena-custodia")
            .subject(adminId)
            .issuedAt(now.minusSeconds(120))
            .expiresAt(now.minusSeconds(60))
            .claim("username", TestSecurityProperties.BOOTSTRAP_USERNAME)
            .build();
        return jwtEncoder.encode(JwtEncoderParameters.from(
            JwsHeader.with(MacAlgorithm.HS256).build(),
            claims
        )).getTokenValue();
    }

    private RequestPostProcessor bearer(String token) {
        return request -> {
            request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer " + token);
            return request;
        };
    }

    private String createUser(String fullName, String username, String password, String role) {
        String userId = UUID.randomUUID().toString();
        String passwordHash = passwordEncoder.encode(password);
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
            passwordHash,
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

    private static MockMultipartFile pdfFile(String name, String contents) {
        return new MockMultipartFile(
            "file",
            name,
            "application/pdf",
            contents.getBytes(StandardCharsets.US_ASCII)
        );
    }

    private static Path createTempDirectory() {
        try {
            Path targetDirectory = Path.of("target");
            Files.createDirectories(targetDirectory);
            Path directory = Files.createTempDirectory(targetDirectory, "sust-api-security-test-");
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

    private record EventBody(
        String action,
        String reason,
        String deliveredByUserId,
        String receivedByUserId,
        String occurredAt
    ) {
    }
}
