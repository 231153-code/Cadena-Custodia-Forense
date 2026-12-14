package org.example.sustcustodia.storage;

public record StoredEvidenceFile(String storageKey, long sizeBytes, String sha256) {
}
