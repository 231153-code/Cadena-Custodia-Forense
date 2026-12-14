package org.example.sustcustodia.integration;

import java.util.List;

public record SustLinkStatusResponse(
    String publicCode,
    boolean remoteEventRegistrationAvailable,
    String lastConsultedAt,
    List<String> visibleEvidenceIds
) {
    public SustLinkStatusResponse {
        visibleEvidenceIds = List.copyOf(visibleEvidenceIds);
    }
}
