package org.example.sustcustodia.persistence;

public record EvidenceRecord(
    String evidenceId,
    String name,
    String description,
    String originalFilename,
    String storageKey,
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
