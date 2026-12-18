package com.bishwajeet.identity.authserver.user;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.bishwajeet.identity.authserver.audit.AuditEventType;
import com.bishwajeet.identity.authserver.audit.AuditService;

@Service
public class UserRegistrationService {

    private final AppUserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final AuditService audit;
    private final Clock clock;

    public UserRegistrationService(AppUserRepository users, PasswordEncoder passwordEncoder,
                                   AuditService audit, Clock clock) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.audit = audit;
        this.clock = clock;
    }

    @Transactional
    public AppUser register(String username, String rawPassword) {
        List<String> problems = PasswordPolicy.check(username, rawPassword);
        if (!problems.isEmpty()) {
            throw new WeakPasswordException(problems);
        }
        if (users.existsByUsernameIgnoreCase(username)) {
            throw new UsernameTakenException(username);
        }
        AppUser user = users.save(new AppUser(username, passwordEncoder.encode(rawPassword),
                Set.of(Role.USER), clock.instant()));
        audit.record(AuditEventType.USER_REGISTERED, user.getUsername(), null);
        return user;
    }

    @Transactional
    public AppUser createAdminIfMissing(String username, String rawPassword) {
        return users.findByUsernameIgnoreCase(username).orElseGet(() -> users.save(
                new AppUser(username, passwordEncoder.encode(rawPassword), Set.of(Role.USER, Role.ADMIN),
                        clock.instant())));
    }

    /** NIST 800-63B style: length over complexity, and no password equal to the username. */
    static final class PasswordPolicy {

        private static final int MIN_LENGTH = 12;

        private PasswordPolicy() {
        }

        static List<String> check(String username, String password) {
            List<String> problems = new ArrayList<>();
            if (password == null || password.length() < MIN_LENGTH) {
                problems.add("must be at least " + MIN_LENGTH + " characters");
                return problems;
            }
            if (password.length() > 128) {
                problems.add("must be at most 128 characters");
            }
            if (password.equalsIgnoreCase(username) || password.toLowerCase().contains(username.toLowerCase())) {
                problems.add("must not contain the username");
            }
            if (password.chars().distinct().count() < 5) {
                problems.add("must not be a repeated pattern");
            }
            return problems;
        }
    }
}
