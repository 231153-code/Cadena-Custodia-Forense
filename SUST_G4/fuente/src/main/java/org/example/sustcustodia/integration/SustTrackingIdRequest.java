package org.example.sustcustodia.integration;

import java.util.UUID;

import jakarta.validation.constraints.NotNull;

public record SustTrackingIdRequest(
    @NotNull UUID idTracking
) {
}
