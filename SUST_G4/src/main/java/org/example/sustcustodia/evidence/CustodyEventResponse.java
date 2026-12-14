package org.example.sustcustodia.evidence;

public record CustodyEventResponse(
    String eventId,
    String evidenceId,
    long sequence,
    String action,
    String reason,
    String deliveredByUserId,
    String deliveredByNameSnapshot,
    String receivedByUserId,
    String receivedByNameSnapshot,
    String recordedByUserId,
    String occurredAt,
    String recordedAt,
    int canonicalVersion,
    String previousEventHash,
    String eventHash
) {
}
