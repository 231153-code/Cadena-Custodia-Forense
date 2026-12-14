package org.example.sustcustodia.custody;

import java.time.Instant;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record CustodyEventRequest(
    @NotNull CustodyAction action,
    @NotBlank @Size(max = 2000) String reason,
    String deliveredByUserId,
    String receivedByUserId,
    Instant occurredAt
) {
}
