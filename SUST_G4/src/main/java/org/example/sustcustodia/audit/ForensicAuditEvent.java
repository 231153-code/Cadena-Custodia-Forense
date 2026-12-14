package org.example.sustcustodia.audit;

public record ForensicAuditEvent(
    String operationType,
    String evidenceId,
    String custodyEventId,
    String responsibleUserId,
    String occurredAtUtc,
    String sourceHash
) {
}
