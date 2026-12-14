package org.example.sustcustodia.evidence;

import java.util.List;

public record EvidenceVerificationResult(
    String evidenceId,
    boolean valid,
    boolean fileValid,
    boolean initialChainValid,
    boolean eventsValid,
    boolean headValid,
    long storedEventCount,
    int observedEventCount,
    List<String> issues
) {
}
