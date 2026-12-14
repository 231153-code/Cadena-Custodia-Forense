package org.example.sustcustodia.evidence;

public record EvidenceReceipt(
    String evidenceId,
    String name,
    String originalFilename,
    long sizeBytes,
    String mimeType,
    String contentHash,
    String registeredAt,
    String initialChainHash
) {
}
