package io.sca.core;

/**
 * Base unchecked exception thrown when SCA analysis encounters an unrecoverable error.
 */
public class ScaException extends RuntimeException {

    public ScaException(String message) {
        super(message);
    }

    public ScaException(String message, Throwable cause) {
        super(message, cause);
    }
}
