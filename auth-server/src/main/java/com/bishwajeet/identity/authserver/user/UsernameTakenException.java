package com.bishwajeet.identity.authserver.user;

public class UsernameTakenException extends RuntimeException {

    public UsernameTakenException(String username) {
        super("Username '" + username + "' is not available");
    }
}
