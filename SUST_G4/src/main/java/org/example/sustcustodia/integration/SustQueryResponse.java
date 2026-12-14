package org.example.sustcustodia.integration;

import com.fasterxml.jackson.databind.JsonNode;

public record SustQueryResponse(
    String operationId,
    JsonNode data
) {
}
