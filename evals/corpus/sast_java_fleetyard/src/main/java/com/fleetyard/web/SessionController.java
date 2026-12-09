package com.fleetyard.web;

import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/session")
public class SessionController {

    @DeleteMapping
    public Map<String, String> signOut(HttpServletRequest request) {
        request.getSession().invalidate();
        return Map.of("status", "signed out");
    }
}
