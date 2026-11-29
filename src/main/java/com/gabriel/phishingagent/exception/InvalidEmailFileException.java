package com.gabriel.phishingagent.exception;

/* The uploaded file is not an analyzable .eml. Answered with 400; 
 no analysis is created. */
public class InvalidEmailFileException extends RuntimeException {

    public InvalidEmailFileException(String message) {
        super(message);
    }
}