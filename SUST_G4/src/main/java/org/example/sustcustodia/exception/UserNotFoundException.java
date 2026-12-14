package org.example.sustcustodia.exception;

public class UserNotFoundException extends ForensicException {

    public UserNotFoundException(String userId) {
        super("No existe un usuario activo con ID: " + userId);
    }
}
