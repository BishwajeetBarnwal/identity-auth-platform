package com.bishwajeet.identity.authserver.user;

import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Component;

/**
 * Hooks into Spring Security's authentication events. Only username/password logins are
 * counted; OAuth2 client authentication at the token endpoint is ignored here.
 */
@Component
public class AuthenticationEventsListener {

    private final LoginAttemptService loginAttempts;

    public AuthenticationEventsListener(LoginAttemptService loginAttempts) {
        this.loginAttempts = loginAttempts;
    }

    @EventListener
    public void onFailure(AuthenticationFailureBadCredentialsEvent event) {
        if (event.getAuthentication() instanceof UsernamePasswordAuthenticationToken token) {
            loginAttempts.onFailure(String.valueOf(token.getPrincipal()));
        }
    }

    @EventListener
    public void onSuccess(AuthenticationSuccessEvent event) {
        if (event.getAuthentication() instanceof UsernamePasswordAuthenticationToken token) {
            loginAttempts.onSuccess(token.getName());
        }
    }
}
