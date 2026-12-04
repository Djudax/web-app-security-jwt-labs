package ua.labs.jwt.audit;

import java.time.Instant;

public record AuditEvent(long id, Instant timestamp, AuditType type, String username,
                         String method, String path, String ip, String details) {}
