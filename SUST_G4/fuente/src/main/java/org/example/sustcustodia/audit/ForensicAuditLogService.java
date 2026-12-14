package org.example.sustcustodia.audit;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.example.sustcustodia.crypto.ForensicHashService;
import org.example.sustcustodia.custody.CustodyAction;
import org.example.sustcustodia.custody.CustodyEventReceipt;
import org.example.sustcustodia.evidence.EvidenceReceipt;
import org.example.sustcustodia.exception.ForensicAuditWriteException;
import org.springframework.stereotype.Service;

@Service
public class ForensicAuditLogService {

    public static final String GENESIS_HASH = "0".repeat(64);
    public static final int CANONICAL_VERSION = 1;
    private static final Pattern SHA_256 = Pattern.compile("[0-9a-f]{64}");

    private final ForensicAuditLogWriter writer;
    private final ForensicHashService hashService;
    private final ObjectMapper objectMapper;

    public ForensicAuditLogService(
        ForensicAuditLogWriter writer,
        ForensicHashService hashService,
        ObjectMapper objectMapper
    ) {
        this.writer = writer;
        this.hashService = hashService;
        this.objectMapper = objectMapper;
    }

    public void evidenceRegistered(EvidenceReceipt receipt, String responsibleUserId) {
        append(new ForensicAuditEvent(
            "EVIDENCE_REGISTERED",
            receipt.evidenceId(),
            null,
            responsibleUserId,
            receipt.registeredAt(),
            receipt.initialChainHash()
        ));
    }

    public void custodyEventRecorded(CustodyEventReceipt receipt, String responsibleUserId) {
        append(new ForensicAuditEvent(
            operationType(receipt.action()),
            receipt.evidenceId(),
            receipt.eventId(),
            responsibleUserId,
            receipt.recordedAt(),
            receipt.eventHash()
        ));
    }

    private String operationType(CustodyAction action) {
        return switch (action) {
            case RECEPCION -> "CUSTODY_RECEIVED";
            case ENTREGA -> "CUSTODY_DELIVERED";
            case TRANSFERENCIA -> "CUSTODY_TRANSFERRED";
        };
    }

    private void append(ForensicAuditEvent event) {
        try {
            writer.append(previousLine -> createLine(event, previousLine));
        } catch (IOException exception) {
            throw new ForensicAuditWriteException(exception);
        }
    }

    private String createLine(ForensicAuditEvent event, String previousLine) {
        long sequence = 1;
        String previousHash = GENESIS_HASH;
        if (!previousLine.isEmpty()) {
            ForensicAuditRecord previous;
            try {
                previous = objectMapper.readValue(previousLine, ForensicAuditRecord.class);
            } catch (JsonProcessingException exception) {
                throw new ForensicAuditWriteException(exception);
            }
            if (previous.recordHash() == null
                || previous.sequence() == null
                || previous.recordId() == null
                || previous.previousHash() == null
                || previous.canonicalVersion() != CANONICAL_VERSION
                || !SHA_256.matcher(previous.recordHash()).matches()) {
                throw new ForensicAuditWriteException(
                    new IllegalStateException("El último registro no contiene un hash válido.")
                );
            }
            try {
                long previousSequence = Long.parseLong(previous.sequence());
                if (previousSequence < 1
                    || !SHA_256.matcher(previous.previousHash()).matches()
                    || !hashService.forensicAuditRecordHash(hashFields(previous))
                        .equals(previous.recordHash())) {
                    throw new ForensicAuditWriteException(
                        new IllegalStateException("El último registro no supera su verificación local.")
                    );
                }
                sequence = Math.addExact(previousSequence, 1);
            } catch (NumberFormatException | ArithmeticException exception) {
                throw new ForensicAuditWriteException(exception);
            }
            previousHash = previous.recordHash();
        }

        String recordId = UUID.randomUUID().toString();
        Map<String, Object> hashFields = fields(event, recordId, sequence, previousHash);
        String recordHash = hashService.forensicAuditRecordHash(hashFields);
        Map<String, Object> completeRecord = new LinkedHashMap<>(hashFields);
        completeRecord.put("recordHash", recordHash);
        return hashService.canonicalJson(completeRecord);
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

    private Map<String, Object> fields(
        ForensicAuditEvent event,
        String recordId,
        long sequence,
        String previousHash
    ) {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("recordId", recordId);
        fields.put("operationType", event.operationType());
        fields.put("evidenceId", event.evidenceId());
        fields.put("custodyEventId", event.custodyEventId());
        fields.put("responsibleUserId", event.responsibleUserId());
        fields.put("occurredAtUtc", event.occurredAtUtc());
        fields.put("sourceHash", event.sourceHash());
        fields.put("canonicalVersion", CANONICAL_VERSION);
        fields.put("sequence", Long.toString(sequence));
        fields.put("previousHash", previousHash);
        return fields;
    }
}
