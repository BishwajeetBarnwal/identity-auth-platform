package com.bishwajeet.identity.authserver.user;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;

import org.junit.jupiter.api.Test;

class AppUserTest {

    private static final Instant T0 = Instant.parse("2026-01-15T10:00:00Z");
    private static final Duration LOCK = Duration.ofMinutes(15);

    private final AppUser user = new AppUser("alice", "{bcrypt}x", Set.of(Role.USER), T0);

    @Test
    void locksOnTheFifthFailure() {
        for (int i = 1; i <= 4; i++) {
            assertThat(user.registerFailedLogin(5, LOCK, T0)).isFalse();
        }
        assertThat(user.registerFailedLogin(5, LOCK, T0)).isTrue();
        assertThat(user.isLocked(T0.plusSeconds(60))).isTrue();
    }

    @Test
    void lockExpiresByItself() {
        for (int i = 0; i < 5; i++) {
            user.registerFailedLogin(5, LOCK, T0);
        }
        assertThat(user.isLocked(T0.plus(LOCK).plusSeconds(1))).isFalse();
    }

    @Test
    void successResetsTheCounter() {
        user.registerFailedLogin(5, LOCK, T0);
        user.registerFailedLogin(5, LOCK, T0);
        user.registerSuccessfulLogin();

        assertThat(user.getFailedAttempts()).isZero();
    }

    @Test
    void rolesRoundTrip() {
        AppUser admin = new AppUser("root", "{bcrypt}x", Set.of(Role.USER, Role.ADMIN), T0);
        assertThat(admin.getRoles()).containsExactlyInAnyOrder(Role.USER, Role.ADMIN);
    }
}
