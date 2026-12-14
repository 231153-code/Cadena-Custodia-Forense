package org.example.sustcustodia.exception;

public class UploadTooLargeException extends ForensicException {

    public UploadTooLargeException(long maximumBytes) {
        super("El archivo excede el límite de " + maximumBytes + " bytes.");
    }
}
