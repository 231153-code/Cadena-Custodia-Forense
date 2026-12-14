package org.example.sustcustodia.integration;

public class SustIntegrationException extends RuntimeException {

    private final int httpStatus;
    private final boolean remoteOutcomeUnknown;
    private final Integer remoteHttpStatus;

    public SustIntegrationException(int httpStatus, String message, boolean remoteOutcomeUnknown) {
        super(message);
        this.httpStatus = httpStatus;
        this.remoteOutcomeUnknown = remoteOutcomeUnknown;
        this.remoteHttpStatus = null;
    }

    public SustIntegrationException(
        int httpStatus,
        String message,
        boolean remoteOutcomeUnknown,
        Throwable cause
    ) {
        super(message, cause);
        this.httpStatus = httpStatus;
        this.remoteOutcomeUnknown = remoteOutcomeUnknown;
        this.remoteHttpStatus = null;
    }

    public SustIntegrationException(
        int httpStatus,
        String message,
        boolean remoteOutcomeUnknown,
        Integer remoteHttpStatus
    ) {
        super(message);
        this.httpStatus = httpStatus;
        this.remoteOutcomeUnknown = remoteOutcomeUnknown;
        this.remoteHttpStatus = remoteHttpStatus;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public boolean remoteOutcomeUnknown() {
        return remoteOutcomeUnknown;
    }

    public Integer remoteHttpStatus() {
        return remoteHttpStatus;
    }
}
