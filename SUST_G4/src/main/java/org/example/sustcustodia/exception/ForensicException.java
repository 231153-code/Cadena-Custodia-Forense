package org.example.sustcustodia.exception;

public class ForensicException extends RuntimeException {

    public ForensicException(String message) {
        super(message);
    }

    public ForensicException(String message, Throwable cause) {
        super(message, cause);
    }
}
