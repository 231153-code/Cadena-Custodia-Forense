package org.example.sustcustodia;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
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
import org.example.sustcustodia.exception.ForensicAuditWriteException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.Assumptions;

class ForensicAuditLogWriterTest {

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
    void writesCanonicalJsonlAndContinuesAfterReopening() throws Exception {
        ForensicAuditLogService firstProcess = newService();
        firstProcess.evidenceRegistered(evidenceReceipt("10000000-0000-4000-8000-000000000001"), userId());
        firstProcess.evidenceRegistered(evidenceReceipt("10000000-0000-4000-8000-000000000002"), userId());

        List<String> firstLines = Files.readAllLines(logPath, StandardCharsets.UTF_8);
        assertEquals(2, firstLines.size());
        assertTrue(Files.readString(logPath, StandardCharsets.UTF_8).endsWith("\n"));
        assertValidChain(firstLines);

        newService().evidenceRegistered(
            evidenceReceipt("10000000-0000-4000-8000-000000000003"),
            userId()
        );
        List<String> reopenedLines = Files.readAllLines(logPath, StandardCharsets.UTF_8);
        assertEquals(3, reopenedLines.size());
        assertValidChain(reopenedLines);
    }

    @Test
    void concurrentAppendsProduceWholeSequentialRecords() throws Exception {
        int workerCount = 8;
        int recordsPerWorker = 8;
        ExecutorService workers = Executors.newFixedThreadPool(workerCount);
        try {
            List<Future<?>> writes = new ArrayList<>();
            for (int worker = 0; worker < workerCount; worker++) {
                int workerNumber = worker;
                writes.add(workers.submit(() -> {
                    ForensicAuditLogService service = newService();
                    for (int record = 0; record < recordsPerWorker; record++) {
                        String evidenceId = UUID.nameUUIDFromBytes(
                            (workerNumber + "-" + record).getBytes(StandardCharsets.UTF_8)
                        ).toString();
                        service.evidenceRegistered(evidenceReceipt(evidenceId), userId());
                    }
                }));
            }
            for (Future<?> write : writes) {
                write.get();
            }
        } finally {
            workers.shutdownNow();
        }

        List<String> lines = Files.readAllLines(logPath, StandardCharsets.UTF_8);
        assertEquals(workerCount * recordsPerWorker, lines.size());
        assertValidChain(lines);
    }

    @Test
    void rejectsSymbolicLogPath() throws Exception {
        Path target = temporaryDirectory.resolve("target.log");
        ForensicAuditTestSupport.createLogFile(target);
        Path symbolicLink = temporaryDirectory.resolve("linked.log");
        try {
            Files.createSymbolicLink(symbolicLink, target.getFileName());
        } catch (IOException | UnsupportedOperationException | SecurityException exception) {
            Assumptions.assumeTrue(false, "El sistema no permite crear enlaces simbólicos en esta prueba.");
        }
        ForensicAuditLogWriter linkWriter = new ForensicAuditLogWriter(
            new ForensicAuditProperties(symbolicLink, helperPath)
        );
        assertThrows(IOException.class, () -> linkWriter.append(previous -> "{}"));
    }

    @Test
    void reportsWriteFailureWhenTheLogCannotBeWritten() throws Exception {
        if (System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).contains("linux")) {
            Files.setPosixFilePermissions(logPath, Set.of(PosixFilePermission.OWNER_READ));
        } else {
            Assumptions.assumeTrue(logPath.toFile().setReadOnly(), "No se pudo marcar el archivo como solo lectura.");
        }
        assertThrows(ForensicAuditWriteException.class, () -> newService().evidenceRegistered(
            evidenceReceipt("10000000-0000-4000-8000-000000000004"),
            userId()
        ));
    }

    private ForensicAuditLogService newService() {
        return new ForensicAuditLogService(
            new ForensicAuditLogWriter(new ForensicAuditProperties(logPath, helperPath)),
            hashService,
            objectMapper
        );
    }

    private EvidenceReceipt evidenceReceipt(String evidenceId) {
        return new EvidenceReceipt(
            evidenceId,
            "fixture",
            "fixture.bin",
            4,
            "application/octet-stream",
            "b".repeat(64),
            "2026-06-02T10:00:00.000Z",
            "c".repeat(64)
        );
    }

    private String userId() {
        return "20000000-0000-4000-8000-000000000001";
    }

    private void assertValidChain(List<String> lines) throws Exception {
        String previousHash = ForensicAuditLogService.GENESIS_HASH;
        long sequence = 1;
        for (String line : lines) {
            JsonNode record = objectMapper.readTree(line);
            assertEquals(Long.toString(sequence), record.path("sequence").asText());
            assertEquals(previousHash, record.path("previousHash").asText());
            Map<String, Object> hashFields = new LinkedHashMap<>();
            hashFields.put("recordId", record.path("recordId").asText());
            hashFields.put("operationType", record.path("operationType").asText());
            hashFields.put("evidenceId", record.path("evidenceId").asText());
            hashFields.put("custodyEventId", record.path("custodyEventId").isNull()
                ? null
                : record.path("custodyEventId").asText());
            hashFields.put("responsibleUserId", record.path("responsibleUserId").asText());
            hashFields.put("occurredAtUtc", record.path("occurredAtUtc").asText());
            hashFields.put("sourceHash", record.path("sourceHash").asText());
            hashFields.put("canonicalVersion", record.path("canonicalVersion").asInt());
            hashFields.put("sequence", record.path("sequence").asText());
            hashFields.put("previousHash", record.path("previousHash").asText());
            String expectedHash = hashService.forensicAuditRecordHash(hashFields);
            assertEquals(expectedHash, record.path("recordHash").asText());
            previousHash = expectedHash;
            sequence++;
        }
    }
}
