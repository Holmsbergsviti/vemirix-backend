package com.fleetyard.web;

import java.util.Map;

import com.fleetyard.config.SessionInterceptor;
import com.fleetyard.config.Staff;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/vehicles")
public class VehicleController {

    record Mileage(long odometer, String note) {
    }

    private final JdbcTemplate jdbc;

    public VehicleController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @PostMapping("/{id}/service")
    public Map<String, Object> service(@RequestAttribute(SessionInterceptor.ATTR) Staff me, @PathVariable long id) {
        jdbc.update("UPDATE vehicles SET last_service = CURRENT_DATE WHERE id = ?", id);
        return Map.of("status", "serviced");
    }

    @PostMapping("/{id}/retire")
    public Map<String, Object> retire(@RequestAttribute(SessionInterceptor.ATTR) Staff me, @PathVariable long id) {
        jdbc.update("UPDATE vehicles SET active = FALSE WHERE id = ?", id);
        return Map.of("status", "retired");
    }

    @PostMapping("/{id}/odometer-reset")
    public Map<String, Object> resetOdometer(@RequestAttribute(SessionInterceptor.ATTR) Staff me,
            @PathVariable long id, @RequestBody Mileage body) {
        jdbc.update("UPDATE vehicles SET odometer = ? WHERE id = ?", body.odometer(), id);
        return Map.of("status", "reset");
    }
}
