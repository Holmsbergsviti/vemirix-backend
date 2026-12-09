package com.fleetyard.config;

import java.util.List;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.servlet.HandlerInterceptor;

@Component
public class RoleGate implements HandlerInterceptor {

    record Entry(String method, String pattern, Role minimum) {
    }

    private static final List<Entry> TABLE = List.of(
            new Entry("POST", "/api/staff", Role.SUPERVISOR),
            new Entry("POST", "/api/vehicles/*/service", Role.MECHANIC),
            new Entry("POST", "/api/vehicles/*/retire", Role.SUPERVISOR),
            new Entry("POST", "/api/parts/import", Role.SUPERVISOR),
            new Entry("POST", "/api/vehicles/*/photos", Role.DRIVER));

    private final AntPathMatcher matcher = new AntPathMatcher();

    @Override
    public boolean preHandle(HttpServletRequest req, HttpServletResponse res, Object handler) throws Exception {
        Staff me = (Staff) req.getAttribute(SessionInterceptor.ATTR);
        for (Entry e : TABLE) {
            if (e.method().equals(req.getMethod()) && matcher.match(e.pattern(), req.getRequestURI())) {
                if (me == null || me.role().ordinal() < e.minimum().ordinal()) {
                    res.sendError(403);
                    return false;
                }
                return true;
            }
        }
        return true;
    }
}
