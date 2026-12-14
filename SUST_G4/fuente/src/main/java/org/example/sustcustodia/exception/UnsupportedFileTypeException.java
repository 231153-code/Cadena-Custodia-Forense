package org.example.sustcustodia.exception;

public class UnsupportedFileTypeException extends ForensicException {

    public UnsupportedFileTypeException() {
        super("Tipo de archivo no permitido o no coincide con su contenido.");
    }
}
