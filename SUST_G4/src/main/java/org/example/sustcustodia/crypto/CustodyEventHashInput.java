package org.example.sustcustodia.crypto;

public record CustodyEventHashInput(
    int canonicalVersion,
    String eventId,
    String evidenceId,
    String contentHash,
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
    String previousEventHash
) {
}
