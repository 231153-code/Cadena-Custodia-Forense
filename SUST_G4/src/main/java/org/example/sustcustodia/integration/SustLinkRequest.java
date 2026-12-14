package org.example.sustcustodia.integration;

import java.util.List;
import java.util.UUID;

import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Size;

public record SustLinkRequest(
    @NotEmpty @Size(max = 100) List<UUID> evidenceIds
) {
}
