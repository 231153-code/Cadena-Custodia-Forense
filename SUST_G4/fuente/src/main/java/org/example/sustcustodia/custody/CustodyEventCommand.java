package org.example.sustcustodia.custody;

import java.time.Instant;

public record CustodyEventCommand(
    CustodyAction action,
    String reason,
    String deliveredByUserId,
    String receivedByUserId,
    Instant occurredAt,
    String recordedByUserId
) {
}
