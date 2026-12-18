package com.bishwajeet.identity.authserver.user;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import com.bishwajeet.identity.authserver.config.IdentityProperties;

/** Creates the first admin from configuration (set IDENTITY_ADMIN_PASSWORD outside local use). */
@Component
public class AdminSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminSeeder.class);

    private final UserRegistrationService registration;
    private final IdentityProperties props;

    public AdminSeeder(UserRegistrationService registration, IdentityProperties props) {
        this.registration = registration;
        this.props = props;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (props.seedAdmin() == null || props.seedAdmin().password() == null) {
            return;
        }
        registration.createAdminIfMissing(props.seedAdmin().username(), props.seedAdmin().password());
        log.info("Admin account '{}' is available", props.seedAdmin().username());
    }
}
