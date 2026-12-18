package com.bishwajeet.identity.authserver.audit;

import java.util.List;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;

public interface AuditEventRepository extends JpaRepository<AuditEvent, UUID> {

    List<AuditEvent> findTop100ByOrderByOccurredAtDesc();

    List<AuditEvent> findByPrincipalIgnoreCaseOrderByOccurredAtDesc(String principal);
}
