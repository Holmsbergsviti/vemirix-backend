package com.fleetyard.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebSetup implements WebMvcConfigurer {

    private final SessionInterceptor sessionInterceptor;
    private final CsrfGuard csrfGuard;
    private final RoleGate roleGate;

    public WebSetup(SessionInterceptor sessionInterceptor, CsrfGuard csrfGuard, RoleGate roleGate) {
        this.sessionInterceptor = sessionInterceptor;
        this.csrfGuard = csrfGuard;
        this.roleGate = roleGate;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(sessionInterceptor)
                .addPathPatterns("/api/**", "/settings/**")
                .excludePathPatterns("/api/session");
        registry.addInterceptor(csrfGuard)
                .addPathPatterns("/api/**")
                .excludePathPatterns("/api/session");
        registry.addInterceptor(roleGate).addPathPatterns("/api/**");
    }
}
