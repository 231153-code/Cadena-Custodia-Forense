package org.example.sustcustodia.integration;

public record SustTrackingRecord(
    String localTrackingId,
    String publicCode,
    String sustTrackingUuid,
    String registeredAt,
    String lastConsultedAt
) {
}
