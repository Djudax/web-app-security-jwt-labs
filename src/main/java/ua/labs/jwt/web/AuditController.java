package ua.labs.jwt.web;

import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import ua.labs.jwt.audit.AuditEvent;
import ua.labs.jwt.audit.AuditService;
import ua.labs.jwt.audit.AuditType;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/audit")
public class AuditController {
    private final AuditService audit;

    public AuditController(AuditService audit) { this.audit = audit; }

    /** All audit notes, optional filters: ?username=&type=&limit= (READ_AUDIT) */
    @GetMapping
    public List<AuditEvent> all(@RequestParam(required = false) String username,
                                @RequestParam(required = false) AuditType type,
                                @RequestParam(required = false) Integer limit) {
        return audit.find(username, type, limit);
    }

    /** Single audit note by id (READ_AUDIT) */
    @GetMapping("/{id}")
    public ResponseEntity<?> one(@PathVariable long id) {
        return audit.byId(id).<ResponseEntity<?>>map(ResponseEntity::ok)
                .orElse(ResponseEntity.status(404).body(Map.of("status", 404, "message", "Audit note not found")));
    }

    /** Aggregated statistics (READ_AUDIT) */
    @GetMapping("/stats")
    public Map<String, Object> stats() { return audit.stats(); }

    /** Own audit notes of the current JWT holder (any authenticated user) */
    @GetMapping("/me")
    public List<AuditEvent> mine(Authentication a) { return audit.find(a.getName(), null, null); }
}
