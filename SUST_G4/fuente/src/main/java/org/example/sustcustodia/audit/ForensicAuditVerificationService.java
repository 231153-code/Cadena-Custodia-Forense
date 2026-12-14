package org.example.sustcustodia.audit;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.example.sustcustodia.crypto.ForensicHashService;
import org.example.sustcustodia.exception.ForensicHashException;
import org.example.sustcustodia.exception.ForensicValidationException;
import org.example.sustcustodia.persistence.UserAccessRepository;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class ForensicAuditVerificationService {

    private static final Pattern SHA_256 = Pattern.compile("[0-9a-f]{64}");
    private static final int MAX_FINDINGS = 100;

    private final JdbcTemplate jdbcTemplate;
    private final UserAccessRepository userAccessRepository;
    private final ForensicAuditProperties properties;
    private final ForensicAuditLogWriter logWriter;
    private final ForensicHashService hashService;
    private final ObjectMapper objectMapper;

    public ForensicAuditVerificationService(
        JdbcTemplate jdbcTemplate,
        UserAccessRepository userAccessRepository,
        ForensicAuditProperties properties,
        ForensicAuditLogWriter logWriter,
        ForensicHashService hashService,
        ObjectMapper objectMapper
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.userAccessRepository = userAccessRepository;
        this.properties = properties;
        this.logWriter = logWriter;
        this.hashService = hashService;
        this.objectMapper = objectMapper;
    }

    public ForensicAuditVerificationResult verify(String requestedByUserId) {
        userAccessRepository.requireActiveUserWithAnyRole(
            requestedByUserId,
            List.of("ADMINISTRADOR", "AUDITOR"),
            "verificar el registro forense externo"
        );

        List<String> findings = new ArrayList<>();
        Map<String, ExpectedOperation> expected = loadExpectedOperations(findings);
        Map<String, ForensicAuditRecord> observed = new HashMap<>();
        Set<String> recordIds = new HashSet<>();
        Set<String> recordHashes = new HashSet<>();
        long recordsExamined = 0;
        Path logPath = properties.logPath().toAbsolutePath().normalize();

        if (hasSymbolicPathComponent(logPath)) {
            addFinding(findings, "LOG_PATH_IS_SYMBOLIC_LINK");
            return result(false, recordsExamined, findings);
        }
        if (!java.nio.file.Files.isRegularFile(logPath, LinkOption.NOFOLLOW_LINKS)) {
            addFinding(findings, "LOG_FILE_MISSING_OR_NOT_REGULAR");
            for (String key : expected.keySet()) {
                addFinding(findings, "SQLITE_OPERATION_MISSING_IN_LOG");
            }
            return result(false, recordsExamined, findings);
        }

        try {
            recordsExamined = logWriter.readLocked(reader -> {
                if (!endsWithNewline(logPath)) {
                    addFinding(findings, "INCOMPLETE_FINAL_LINE");
                }
                return examineLines(reader, expected, observed, recordIds, recordHashes, findings);
            });
        } catch (IOException | SecurityException exception) {
            addFinding(findings, "LOG_FILE_UNREADABLE");
        }

        for (String key : expected.keySet()) {
            if (!observed.containsKey(key)) {
                addFinding(findings, "SQLITE_OPERATION_MISSING_IN_LOG");
            }
        }
        return result(findings.isEmpty(), recordsExamined, findings);
    }

    private long examineLines(
        BufferedReader reader,
        Map<String, ExpectedOperation> expected,
        Map<String, ForensicAuditRecord> observed,
        Set<String> recordIds,
        Set<String> recordHashes,
        List<String> findings
    ) throws IOException {
        long recordsExamined = 0;
        long expectedSequence = 1;
        String expectedPreviousHash = ForensicAuditLogService.GENESIS_HASH;
        String line;
        while ((line = reader.readLine()) != null) {
            recordsExamined++;
            if (line.isBlank()) {
                addFinding(findings, "EMPTY_OR_INCOMPLETE_LINE");
                expectedSequence++;
                continue;
            }
            ForensicAuditRecord record = parseRecord(line, findings);
            if (record == null) {
                expectedSequence++;
                continue;
            }
            verifyRecord(record, expectedSequence, expectedPreviousHash, findings);
            expectedSequence++;
            expectedPreviousHash = record.recordHash();
            correlate(record, expected, observed, findings);
            if (!recordIds.add(record.recordId())) {
                addFinding(findings, "DUPLICATE_RECORD_ID");
            }
            if (record.recordHash() != null && !recordHashes.add(record.recordHash())) {
                addFinding(findings, "DUPLICATE_RECORD_HASH");
            }
        }
        return recordsExamined;
    }

    private Map<String, ExpectedOperation> loadExpectedOperations(List<String> findings) {
        Map<String, ExpectedOperation> expected = new LinkedHashMap<>();
        jdbcTemplate.query(
            """
                SELECT evidence_id, registered_by_user_id, registered_at, initial_chain_hash
                FROM evidence
                """,
            resultSet -> {
                ExpectedOperation operation = new ExpectedOperation(
                    "EVIDENCE_REGISTERED",
                    resultSet.getString("evidence_id"),
                    null,
                    resultSet.getString("registered_by_user_id"),
                    resultSet.getString("registered_at"),
                    resultSet.getString("initial_chain_hash")
                );
                putExpected(expected, operation, findings);
            }
        );
        jdbcTemplate.query(
            """
                SELECT event_id, evidence_id, action, recorded_by_user_id, recorded_at, event_hash
                FROM custody_events
                """,
            resultSet -> {
                String operationType = custodyOperationType(resultSet.getString("action"));
                if (operationType == null) {
                    addFinding(findings, "UNSUPPORTED_SQLITE_OPERATION");
                    return;
                }
                ExpectedOperation operation = new ExpectedOperation(
                    operationType,
                    resultSet.getString("evidence_id"),
                    resultSet.getString("event_id"),
                    resultSet.getString("recorded_by_user_id"),
                    resultSet.getString("recorded_at"),
                    resultSet.getString("event_hash")
                );
                putExpected(expected, operation, findings);
            }
        );
        return expected;
    }

    private void putExpected(
        Map<String, ExpectedOperation> expected,
        ExpectedOperation operation,
        List<String> findings
    ) {
        if (expected.putIfAbsent(operation.key(), operation) != null) {
            addFinding(findings, "DUPLICATE_SQLITE_OPERATION");
        }
    }

    private ForensicAuditRecord parseRecord(String line, List<String> findings) {
        try {
            ForensicAuditRecord record = objectMapper.readValue(line, ForensicAuditRecord.class);
            if (record.recordId() == null
                || record.operationType() == null
                || record.evidenceId() == null
                || record.responsibleUserId() == null
                || record.occurredAtUtc() == null
                || record.sourceHash() == null
                || record.sequence() == null
                || record.previousHash() == null
                || record.recordHash() == null
                || (record.operationType().startsWith("CUSTODY_") && record.custodyEventId() == null)) {
                addFinding(findings, "INCOMPLETE_RECORD");
                return null;
            }
            return record;
        } catch (JsonProcessingException exception) {
            addFinding(findings, "INVALID_JSON_LINE");
            return null;
        }
    }

    private void verifyRecord(
        ForensicAuditRecord record,
        long expectedSequence,
        String expectedPreviousHash,
        List<String> findings
    ) {
        if (record.canonicalVersion() != ForensicAuditLogService.CANONICAL_VERSION) {
            addFinding(findings, "UNSUPPORTED_CANONICAL_VERSION");
        }
        try {
            if (Long.parseLong(record.sequence()) != expectedSequence) {
                addFinding(findings, "SEQUENCE_MISMATCH");
            }
        } catch (NumberFormatException exception) {
            addFinding(findings, "INVALID_SEQUENCE");
        }
        if (!expectedPreviousHash.equals(record.previousHash())) {
            addFinding(findings, "PREVIOUS_HASH_MISMATCH");
        }
        if (!SHA_256.matcher(record.previousHash()).matches()
            || !SHA_256.matcher(record.recordHash()).matches()
            || !SHA_256.matcher(record.sourceHash()).matches()) {
            addFinding(findings, "INVALID_SHA256_FORMAT");
        }
        if (!record.occurredAtUtc().endsWith("Z")) {
            addFinding(findings, "TIMESTAMP_NOT_UTC");
        } else {
            try {
                Instant.parse(record.occurredAtUtc());
            } catch (DateTimeParseException exception) {
                addFinding(findings, "INVALID_TIMESTAMP");
            }
        }
        try {
            String expectedHash = hashService.forensicAuditRecordHash(hashFields(record));
            if (!expectedHash.equals(record.recordHash())) {
                addFinding(findings, "RECORD_HASH_MISMATCH");
            }
        } catch (ForensicHashException | ForensicValidationException exception) {
            addFinding(findings, "RECORD_HASH_UNVERIFIABLE");
        }
    }

    private void correlate(
        ForensicAuditRecord record,
        Map<String, ExpectedOperation> expected,
        Map<String, ForensicAuditRecord> observed,
        List<String> findings
    ) {
        String key = operationKey(
            record.operationType(),
            record.custodyEventId() == null ? record.evidenceId() : record.custodyEventId()
        );
        if (observed.putIfAbsent(key, record) != null) {
            addFinding(findings, "DUPLICATE_OPERATION_RECORD");
        }
        ExpectedOperation expectedOperation = expected.get(key);
        if (expectedOperation == null) {
            addFinding(findings, "LOG_RECORD_WITHOUT_SQLITE_OPERATION");
            return;
        }
        if (!expectedOperation.matches(record)) {
            addFinding(findings, "SQLITE_LOG_MISMATCH");
        }
    }

    private Map<String, Object> hashFields(ForensicAuditRecord record) {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("recordId", record.recordId());
        fields.put("operationType", record.operationType());
        fields.put("evidenceId", record.evidenceId());
        fields.put("custodyEventId", record.custodyEventId());
        fields.put("responsibleUserId", record.responsibleUserId());
        fields.put("occurredAtUtc", record.occurredAtUtc());
        fields.put("sourceHash", record.sourceHash());
        fields.put("canonicalVersion", record.canonicalVersion());
        fields.put("sequence", record.sequence());
        fields.put("previousHash", record.previousHash());
        return fields;
    }

    private String custodyOperationType(String action) {
        return switch (action) {
            case "RECEPCION" -> "CUSTODY_RECEIVED";
            case "ENTREGA" -> "CUSTODY_DELIVERED";
            case "TRANSFERENCIA" -> "CUSTODY_TRANSFERRED";
            default -> null;
        };
    }

    private static String operationKey(String operationType, String entityId) {
        return operationType + ":" + entityId;
    }

    private boolean hasSymbolicPathComponent(Path path) {
        Path current = path.getRoot();
        for (Path component : path) {
            current = current.resolve(component);
            if (java.nio.file.Files.isSymbolicLink(current)) {
                return true;
            }
        }
        return false;
    }

    private boolean endsWithNewline(Path path) throws IOException {
        long size = java.nio.file.Files.size(path);
        if (size == 0) {
            return true;
        }
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer lastByte = ByteBuffer.allocate(1);
            return channel.read(lastByte, size - 1) == 1 && lastByte.array()[0] == '\n';
        }
    }

    private void addFinding(List<String> findings, String finding) {
        if (findings.size() < MAX_FINDINGS) {
            findings.add(finding);
        } else if (!findings.contains("FINDINGS_TRUNCATED")) {
            findings.add("FINDINGS_TRUNCATED");
        }
    }

    private ForensicAuditVerificationResult result(
        boolean valid,
        long recordsExamined,
        List<String> findings
    ) {
        return new ForensicAuditVerificationResult(valid, recordsExamined, List.copyOf(findings));
    }

    private record ExpectedOperation(
        String operationType,
        String evidenceId,
        String custodyEventId,
        String responsibleUserId,
        String occurredAtUtc,
        String sourceHash
    ) {
        private String key() {
            return operationKey(
                operationType,
                custodyEventId == null ? evidenceId : custodyEventId
            );
        }

        private boolean matches(ForensicAuditRecord record) {
            return operationType.equals(record.operationType())
                && evidenceId.equals(record.evidenceId())
                && java.util.Objects.equals(custodyEventId, record.custodyEventId())
                && responsibleUserId.equals(record.responsibleUserId())
                && occurredAtUtc.equals(record.occurredAtUtc())
                && sourceHash.equals(record.sourceHash());
        }
    }
}
