package org.example.sustcustodia.audit;

public record ForensicAuditRecord(
    String recordId,
    String operationType,
    String evidenceId,
    String custodyEventId,
    String responsibleUserId,
    String occurredAtUtc,
    String sourceHash,
    int canonicalVersion,
    String sequence,
    String previousHash,
    String recordHash
) {
}
