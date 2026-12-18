package com.bishwajeet.identity.authserver.user;

import java.time.Clock;
import java.time.Instant;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.bishwajeet.identity.authserver.audit.AuditEventType;
import com.bishwajeet.identity.authserver.audit.AuditService;
import com.bishwajeet.identity.authserver.config.IdentityProperties;

/**
 * Brute-force protection: after N failed logins the account is locked for a while.
 * The lock is time-based, so no admin action is needed for a user who simply mistyped.
 */
@Service
public class LoginAttemptService {

    private final AppUserRepository users;
    private final AuditService audit;
    private final IdentityProperties.Lockout lockout;
    private final Clock clock;

    public LoginAttemptService(AppUserRepository users, AuditService audit, IdentityProperties props, Clock clock) {
        this.users = users;
        this.audit = audit;
        this.lockout = props.lockout();
        this.clock = clock;
    }

    @Transactional
    public void onFailure(String username) {
        Instant now = clock.instant();
        audit.record(AuditEventType.LOGIN_FAILURE, username, null);
        users.findByUsernameIgnoreCase(username).ifPresent(user -> {
            if (user.registerFailedLogin(lockout.maxFailedAttempts(), lockout.lockDuration(), now)) {
                audit.record(AuditEventType.ACCOUNT_LOCKED, user.getUsername(),
                        "locked until " + user.getLockedUntil());
            }
        });
    }

    @Transactional
    public void onSuccess(String username) {
        audit.record(AuditEventType.LOGIN_SUCCESS, username, null);
        users.findByUsernameIgnoreCase(username).ifPresent(AppUser::registerSuccessfulLogin);
    }
}
