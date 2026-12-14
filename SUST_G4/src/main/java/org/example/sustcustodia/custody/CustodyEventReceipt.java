package org.example.sustcustodia.custody;

public record CustodyEventReceipt(
    String eventId,
    String evidenceId,
    long sequence,
    CustodyAction action,
    String occurredAt,
    String recordedAt,
    String previousEventHash,
    String eventHash
) {
}
