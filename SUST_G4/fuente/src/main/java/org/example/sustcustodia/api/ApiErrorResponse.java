package org.example.sustcustodia.api;

public record ApiErrorResponse(
    int status,
    String error,
    String message
) {
}
