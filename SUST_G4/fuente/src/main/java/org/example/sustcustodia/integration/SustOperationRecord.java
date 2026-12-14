package org.example.sustcustodia.integration;

public record SustOperationRecord(
    String operationId,
    String operationType,
    String localTrackingId,
    String targetPublicCode,
    String idempotencyKey,
    String requestHash,
    String status,
    Integer responseHttpStatus,
    String responseSummaryJson,
    String requestedByUserId,
    String createdAt,
    String updatedAt
) {
}
