package com.fleetyard.web;

import java.util.Map;
import java.util.Set;

import com.fleetyard.config.Role;
import com.fleetyard.config.SessionInterceptor;
import com.fleetyard.config.Staff;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/staff")
public class StaffController {

    record NewStaff(String login, Role role) {
    }

    private static final Set<Role> INVITABLE = Set.of(Role.DRIVER, Role.MECHANIC);

    private final StaffStore store;

    public StaffController(StaffStore store) {
        this.store = store;
    }

    @PostMapping
    public Map<String, Object> add(@RequestAttribute(SessionInterceptor.ATTR) Staff me, @RequestBody NewStaff body) {
        long id = store.create(body.login(), body.role());
        return Map.of("id", id);
    }

    @PostMapping("/contractors")
    public Map<String, Object> addContractor(@RequestAttribute(SessionInterceptor.ATTR) Staff me,
            @RequestBody NewStaff body) {
        if (!INVITABLE.contains(body.role())) {
            throw new IllegalArgumentException("role not invitable");
        }
        long id = store.create(body.login(), body.role());
        return Map.of("id", id);
    }

    @PutMapping("/{id}/role")
    public Map<String, Object> promote(@RequestAttribute(SessionInterceptor.ATTR) Staff me, @PathVariable long id,
            @RequestBody NewStaff body) {
        if (me.role() != Role.OWNER) {
            throw new IllegalStateException("owners only");
        }
        store.updateRole(id, body.role());
        return Map.of("id", id);
    }
}
