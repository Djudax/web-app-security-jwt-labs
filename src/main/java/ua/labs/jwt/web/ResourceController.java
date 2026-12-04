package ua.labs.jwt.web;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class ResourceController {

    private static List<String> auths(Authentication a) {
        return a.getAuthorities().stream().map(x -> x.getAuthority()).toList();
    }

    @GetMapping("/public/hello")
    public Map<String, Object> hello() {
        return Map.of("message", "Public endpoint - no JWT required", "time", Instant.now().toString());
    }

    @GetMapping("/user/profile")
    public Map<String, Object> profile(Authentication a) {
        return Map.of("username", a.getName(), "authorities", auths(a), "requiredAuthority", "READ_PROFILE");
    }

    @GetMapping("/manager/reports")
    public Map<String, Object> reports(Authentication a) {
        return Map.of("requestedBy", a.getName(), "requiredAuthority", "READ_REPORTS",
                "reports", List.of(Map.of("id", 1, "title", "Q4 sales", "total", 125000),
                                   Map.of("id", 2, "title", "Monthly users", "total", 4310)));
    }

    @GetMapping("/admin/dashboard")
    public Map<String, Object> dashboard(Authentication a) {
        return Map.of("admin", a.getName(), "requiredRole", "ROLE_ADMIN",
                "users", List.of("user", "manager", "admin", "auditor"), "systemStatus", "UP");
    }

    @DeleteMapping("/admin/users/{username}")
    public Map<String, Object> deleteUser(@PathVariable String username, Authentication a) {
        return Map.of("deleted", username, "by", a.getName(), "requiredRole", "ROLE_ADMIN");
    }
}
