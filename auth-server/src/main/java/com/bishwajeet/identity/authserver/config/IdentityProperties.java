package com.bishwajeet.identity.authserver.config;

import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * @param issuer          issuer URL written into every token
 * @param webClient       public SPA/web client using authorization_code + PKCE
 * @param serviceClient   machine-to-machine client using client_credentials
 * @param lockout         brute-force protection settings
 * @param seedAdmin       admin account created on first start when the user table is empty
 */
@ConfigurationProperties(prefix = "identity")
public record IdentityProperties(
        String issuer,
        WebClient webClient,
        ServiceClient serviceClient,
        Lockout lockout,
        SeedAdmin seedAdmin) {

    public record WebClient(String clientId, String redirectUri) {
    }

    public record ServiceClient(String clientId, String clientSecret) {
    }

    public record Lockout(int maxFailedAttempts, Duration lockDuration) {
    }

    public record SeedAdmin(String username, String password) {
    }
}
