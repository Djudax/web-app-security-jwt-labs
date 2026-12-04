package ua.labs.jwt.audit;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.stream.Collectors;

@Service
public class AuditService {
    private final List<AuditEvent> events = new CopyOnWriteArrayList<>();
    private final AtomicLong seq = new AtomicLong();

    public void record(AuditType type, String username, HttpServletRequest req, String details) {
        events.add(new AuditEvent(seq.incrementAndGet(), Instant.now(), type,
                username == null ? "anonymous" : username,
                req.getMethod(), req.getRequestURI(), req.getRemoteAddr(), details));
    }

    public List<AuditEvent> find(String username, AuditType type, Integer limit) {
        var stream = events.stream()
                .filter(e -> username == null || e.username().equals(username))
                .filter(e -> type == null || e.type() == type)
                .sorted(Comparator.comparingLong(AuditEvent::id).reversed());
        if (limit != null) stream = stream.limit(limit);
        return stream.toList();
    }

    public Optional<AuditEvent> byId(long id) {
        return events.stream().filter(e -> e.id() == id).findFirst();
    }

    public Map<String, Object> stats() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("total", events.size());
        m.put("byType", events.stream().collect(Collectors.groupingBy(e -> e.type().name(), TreeMap::new, Collectors.counting())));
        m.put("byUser", events.stream().collect(Collectors.groupingBy(AuditEvent::username, TreeMap::new, Collectors.counting())));
        return m;
    }
}
