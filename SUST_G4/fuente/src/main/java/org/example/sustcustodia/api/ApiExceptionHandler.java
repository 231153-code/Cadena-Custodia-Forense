package org.example.sustcustodia.api;

import org.example.sustcustodia.exception.AuthorizationException;
import org.example.sustcustodia.exception.EvidenceNotFoundException;
import org.example.sustcustodia.exception.ForensicAuditWriteException;
import org.example.sustcustodia.exception.ForensicValidationException;
import org.example.sustcustodia.exception.UnsupportedFileTypeException;
import org.example.sustcustodia.exception.UploadTooLargeException;
import org.example.sustcustodia.exception.UserNotFoundException;
import org.example.sustcustodia.integration.SustIntegrationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.MissingRequestHeaderException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import jakarta.validation.ConstraintViolationException;

@RestControllerAdvice
public class ApiExceptionHandler {

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ApiErrorResponse> unauthorized(AuthenticationException exception) {
        return error(HttpStatus.UNAUTHORIZED, "Credenciales inválidas.");
    }

    @ExceptionHandler({AuthorizationException.class, AccessDeniedException.class})
    public ResponseEntity<ApiErrorResponse> forbidden(Exception exception) {
        return error(HttpStatus.FORBIDDEN, "No tiene permiso para realizar esta operación.");
    }

    @ExceptionHandler({EvidenceNotFoundException.class, UserNotFoundException.class})
    public ResponseEntity<ApiErrorResponse> notFound(Exception exception) {
        return error(HttpStatus.NOT_FOUND, "No se encontró el recurso solicitado.");
    }

    @ExceptionHandler({ForensicValidationException.class, MethodArgumentNotValidException.class,
        HttpMessageNotReadableException.class, MethodArgumentTypeMismatchException.class,
        MissingServletRequestParameterException.class, MissingRequestHeaderException.class,
        ConstraintViolationException.class})
    public ResponseEntity<ApiErrorResponse> badRequest(Exception exception) {
        return error(HttpStatus.BAD_REQUEST, "La solicitud contiene datos inválidos.");
    }

    @ExceptionHandler(UnsupportedFileTypeException.class)
    public ResponseEntity<ApiErrorResponse> unsupportedFile(UnsupportedFileTypeException exception) {
        return error(HttpStatus.UNSUPPORTED_MEDIA_TYPE, exception.getMessage());
    }

    @ExceptionHandler({UploadTooLargeException.class, MaxUploadSizeExceededException.class})
    public ResponseEntity<ApiErrorResponse> payloadTooLarge(Exception exception) {
        return error(HttpStatus.PAYLOAD_TOO_LARGE, "El archivo excede el tamaño permitido.");
    }

    @ExceptionHandler(SustIntegrationException.class)
    public ResponseEntity<ApiErrorResponse> sustIntegration(SustIntegrationException exception) {
        HttpStatus status = HttpStatus.valueOf(exception.httpStatus());
        return error(status, exception.getMessage());
    }

    @ExceptionHandler(ForensicAuditWriteException.class)
    public ResponseEntity<ApiErrorResponse> forensicAuditWrite(ForensicAuditWriteException exception) {
        return error(HttpStatus.SERVICE_UNAVAILABLE, exception.getMessage());
    }

    private ResponseEntity<ApiErrorResponse> error(HttpStatus status, String message) {
        return ResponseEntity.status(status)
            .body(new ApiErrorResponse(status.value(), status.getReasonPhrase(), message));
    }
}
