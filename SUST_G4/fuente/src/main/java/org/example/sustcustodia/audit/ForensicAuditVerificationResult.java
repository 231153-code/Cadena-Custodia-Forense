package org.example.sustcustodia.audit;

import java.util.List;

public record ForensicAuditVerificationResult(
    boolean valid,
    long recordsExamined,
    List<String> findings
) {
}
