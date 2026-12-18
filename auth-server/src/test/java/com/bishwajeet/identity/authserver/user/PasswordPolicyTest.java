package com.bishwajeet.identity.authserver.user;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class PasswordPolicyTest {

    @Test
    void longPassphraseIsAccepted() {
        assertThat(UserRegistrationService.PasswordPolicy.check("alice", "correct horse battery staple")).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"short", "aaaaaaaaaaaaaaaa", "my-name-is-alice-ok"})
    void weakPasswordsAreRejected(String password) {
        assertThat(UserRegistrationService.PasswordPolicy.check("alice", password)).isNotEmpty();
    }
}
