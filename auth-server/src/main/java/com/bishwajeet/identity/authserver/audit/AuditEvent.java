package com.bishwajeet.identity.authserver.audit;

import java.time.Instant;
import java.util.UUID;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/** Append-only security audit trail. Passwords and tokens are never written here. */
@Entity
@Table(name = "audit_events")
public class AuditEvent {

    @Id
    private UUID id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 30)
    private AuditEventType type;

    @Column(nullable = false, length = 60)
    private String principal;

    @Column(length = 255)
    private String detail;

    @Column(name = "occurred_at", nullable = false)
    private Instant occurredAt;

    protected AuditEvent() {
        // for JPA
    }

    public AuditEvent(AuditEventType type, String principal, String detail, Instant occurredAt) {
        this.id = UUID.randomUUID();
        this.type = type;
        this.principal = principal.length() > 60 ? principal.substring(0, 60) : principal;
        this.detail = detail;
        this.occurredAt = occurredAt;
    }

    public UUID getId() {
        return id;
    }

    public AuditEventType getType() {
        return type;
    }

    public String getPrincipal() {
        return principal;
    }

    public String getDetail() {
        return detail;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }
}
