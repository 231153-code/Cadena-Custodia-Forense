package org.example.sustcustodia.evidence;

public record EvidenceResponse(
    String evidenceId,
    String name,
    String description,
    String originalFilename,
    long sizeBytes,
    String mimeType,
    String hashAlgorithm,
    String contentHash,
    String registeredByUserId,
    String registeredAt,
    int initialChainVersion,
    String initialChainHash,
    long custodyEventCount,
    String custodyHeadHash
) {
}
