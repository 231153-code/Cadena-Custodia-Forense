package org.example.sustcustodia.exception;

public class EvidenceNotFoundException extends ForensicException {

    public EvidenceNotFoundException(String evidenceId) {
        super("No existe la evidencia: " + evidenceId);
    }
}
