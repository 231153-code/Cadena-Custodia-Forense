package org.example.sustcustodia.evidence;

import java.io.InputStream;

public record EvidenceDownload(
    InputStream content,
    String filename,
    String mimeType,
    long sizeBytes
) {
}
