package org.example.sustcustodia;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.example.sustcustodia.audit.ForensicAuditLogService;
import org.example.sustcustodia.audit.ForensicAuditLogWriter;
import org.example.sustcustodia.audit.ForensicAuditProperties;
import org.example.sustcustodia.crypto.ForensicHashService;
import org.example.sustcustodia.evidence.EvidenceReceipt;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

@EnabledOnOs(OS.LINUX)
class ForensicAuditLinuxIntegrationTest {

    @TempDir
    Path temporaryDirectory;

    private Path logPath;
    private Path helperPath;
    private ObjectMapper objectMapper;
    private ForensicHashService hashService;

    @BeforeEach
    void setUp() throws IOException {
        logPath = temporaryDirectory.resolve("cadena.log");
        ForensicAuditTestSupport.createLogFile(logPath);
        helperPath = ForensicAuditTestSupport.compileHelper(temporaryDirectory);
        objectMapper = new ObjectMapper();
        hashService = new ForensicHashService(objectMapper);
    }

    @Test
    void serializesConcurrentProcessesAndPersistsCompleteLines() throws Exception {
        int workersCount = 8;
        int recordsPerWorker = 8;
        ExecutorService workers = Executors.newFixedThreadPool(workersCount);
        try {
            List<Future<?>> appends = new ArrayList<>();
            for (int worker = 0; worker < workersCount; worker++) {
                int workerId = worker;
                appends.add(workers.submit(() -> {
                    ForensicAuditLogService service = newService();
                    for (int index = 0; index < recordsPerWorker; index++) {
                        String evidenceId = UUID.nameUUIDFromBytes(
                            (workerId + ":" + index).getBytes(StandardCharsets.UTF_8)
                        ).toString();
                        service.evidenceRegistered(new EvidenceReceipt(
                            evidenceId,
                            "linux fixture",
                            "fixture.bin",
                            1,
                            "application/octet-stream",
                            "b".repeat(64),
                            Instant.parse("2026-06-02T10:00:00Z").toString(),
                            "c".repeat(64)
                        ), "20000000-0000-4000-8000-000000000001");
                    }
                }));
            }
            for (Future<?> append : appends) {
                append.get();
            }
        } finally {
            workers.shutdownNow();
        }

        List<String> persistedLines = Files.readAllLines(logPath, StandardCharsets.UTF_8);
        assertEquals(workersCount * recordsPerWorker, persistedLines.size());
        assertTrue(Files.readString(logPath, StandardCharsets.UTF_8).endsWith("\n"));

        String previousHash = ForensicAuditLogService.GENESIS_HASH;
        for (int index = 0; index < persistedLines.size(); index++) {
            JsonNode record = objectMapper.readTree(persistedLines.get(index));
            assertEquals(Integer.toString(index + 1), record.path("sequence").asText());
            assertEquals(previousHash, record.path("previousHash").asText());
            previousHash = record.path("recordHash").asText();
        }
        assertEquals(64, previousHash.length());

        ForensicAuditLogService reopened = newService();
        reopened.evidenceRegistered(new EvidenceReceipt(
            "30000000-0000-4000-8000-000000000001",
            "after reopen",
            "fixture.bin",
            1,
            "application/octet-stream",
            "d".repeat(64),
            "2026-06-02T11:00:00Z",
            "e".repeat(64)
        ), "20000000-0000-4000-8000-000000000001");
        assertEquals(workersCount * recordsPerWorker + 1,
            Files.readAllLines(logPath, StandardCharsets.UTF_8).size());
    }

    private ForensicAuditLogService newService() {
        return new ForensicAuditLogService(
            new ForensicAuditLogWriter(new ForensicAuditProperties(logPath, helperPath)),
            hashService,
            objectMapper
        );
    }
}
