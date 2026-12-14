package org.example.sustcustodia.integration;

import com.fasterxml.jackson.databind.JsonNode;

public record SustOperationResponse(
    String operationId,
    String operationType,
    String status,
    Integer responseHttpStatus,
    String createdAt,
    String updatedAt,
    boolean replayed,
    JsonNode responseSummary
) {
}
