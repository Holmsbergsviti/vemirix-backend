package com.fleetyard.web;

import com.fleetyard.config.SessionInterceptor;
import com.fleetyard.config.Staff;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;

@Controller
@RequestMapping("/settings")
public class SettingsController {

    private final StaffStore store;

    public SettingsController(StaffStore store) {
        this.store = store;
    }

    @PostMapping("/phone")
    public String phone(@RequestAttribute(SessionInterceptor.ATTR) Staff me, @RequestParam String phone) {
        store.updatePhone(me.id(), phone);
        return "redirect:/settings";
    }

    @PostMapping("/recovery-email")
    public String recovery(@RequestAttribute(SessionInterceptor.ATTR) Staff me, @RequestParam String email) {
        store.updateRecoveryEmail(me.id(), email);
        return "redirect:/settings";
    }
}
