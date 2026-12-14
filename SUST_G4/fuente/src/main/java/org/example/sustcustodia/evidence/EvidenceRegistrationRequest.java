package org.example.sustcustodia.evidence;

import java.io.InputStream;

public record EvidenceRegistrationRequest(
    String name,
    String description,
    String originalFilename,
    String mimeType,
    InputStream content,
    String registeredByUserId
) {
}
