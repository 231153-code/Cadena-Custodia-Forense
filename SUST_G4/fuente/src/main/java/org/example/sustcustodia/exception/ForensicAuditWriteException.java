package org.example.sustcustodia.exception;

public class ForensicAuditWriteException extends ForensicException {

    public ForensicAuditWriteException(Throwable cause) {
        super(
            "La operación SQLite pudo confirmarse, pero no se pudo completar su registro forense externo.",
            cause
        );
    }
}
