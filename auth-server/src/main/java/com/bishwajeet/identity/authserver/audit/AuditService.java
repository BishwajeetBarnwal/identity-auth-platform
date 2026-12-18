package com.bishwajeet.identity.authserver.audit;

import java.time.Clock;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger("AUDIT");

    private final AuditEventRepository events;
    private final Clock clock;

    public AuditService(AuditEventRepository events, Clock clock) {
        this.events = events;
        this.clock = clock;
    }

    @Transactional
    public void record(AuditEventType type, String principal, String detail) {
        events.save(new AuditEvent(type, principal, detail, clock.instant()));
        log.info("type={} principal={}{}", type, principal, detail == null ? "" : " detail=" + detail);
    }

    @Transactional(readOnly = true)
    public List<AuditEvent> latest() {
        return events.findTop100ByOrderByOccurredAtDesc();
    }

    @Transactional(readOnly = true)
    public List<AuditEvent> forPrincipal(String principal) {
        return events.findByPrincipalIgnoreCaseOrderByOccurredAtDesc(principal);
    }
}
