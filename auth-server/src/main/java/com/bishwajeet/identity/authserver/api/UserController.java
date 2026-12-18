package com.bishwajeet.identity.authserver.api;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.bishwajeet.identity.authserver.audit.AuditEvent;
import com.bishwajeet.identity.authserver.audit.AuditEventType;
import com.bishwajeet.identity.authserver.audit.AuditService;
import com.bishwajeet.identity.authserver.user.AppUser;
import com.bishwajeet.identity.authserver.user.Role;
import com.bishwajeet.identity.authserver.user.UserRegistrationService;
import com.bishwajeet.identity.authserver.user.UsernameTakenException;
import com.bishwajeet.identity.authserver.user.WeakPasswordException;

@RestController
@RequestMapping("/api/v1")
public class UserController {

    private final UserRegistrationService registration;
    private final AuditService audit;

    public UserController(UserRegistrationService registration, AuditService audit) {
        this.registration = registration;
        this.audit = audit;
    }

    @PostMapping("/users")
    public ResponseEntity<UserResponse> register(@Valid @RequestBody RegisterRequest request) {
        AppUser user = registration.register(request.username(), request.password());
        return ResponseEntity.created(URI.create("/api/v1/users/" + user.getId()))
                .body(new UserResponse(user.getId(), user.getUsername(), user.getRoles()));
    }

    /** Admin only (see WebSecurityConfig). */
    @GetMapping("/audit")
    public List<AuditResponse> audit(@RequestParam(required = false) String principal) {
        List<AuditEvent> events = principal == null ? audit.latest() : audit.forPrincipal(principal);
        return events.stream()
                .map(e -> new AuditResponse(e.getType(), e.getPrincipal(), e.getDetail(), e.getOccurredAt()))
                .toList();
    }

    @ExceptionHandler(WeakPasswordException.class)
    ProblemDetail weakPassword(WeakPasswordException ex) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, ex.getMessage());
        problem.setTitle("Password does not meet policy");
        problem.setProperty("problems", ex.getProblems());
        return problem;
    }

    @ExceptionHandler(UsernameTakenException.class)
    ProblemDetail taken(UsernameTakenException ex) {
        return ProblemDetail.forStatusAndDetail(HttpStatus.CONFLICT, ex.getMessage());
    }

    public record RegisterRequest(
            @NotBlank @Pattern(regexp = "[a-zA-Z0-9._-]{3,60}") String username,
            @NotBlank String password) {
    }

    public record UserResponse(UUID id, String username, Set<Role> roles) {
    }

    public record AuditResponse(AuditEventType type, String principal, String detail, Instant occurredAt) {
    }
}
