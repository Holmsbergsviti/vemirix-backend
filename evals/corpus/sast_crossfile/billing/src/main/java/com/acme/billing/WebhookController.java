package com.acme.billing;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/billing")
public class WebhookController {

    private final WebhookService webhooks;
    private final StatementService statements;

    public WebhookController(WebhookService webhooks, StatementService statements) {
        this.webhooks = webhooks;
        this.statements = statements;
    }

    @PostMapping("/webhooks/test")
    public String test(@RequestParam String callbackUrl) {
        return webhooks.ping(callbackUrl);
    }

    @GetMapping("/statements/{id}")
    public byte[] statement(@PathVariable long id) throws Exception {
        return statements.loadStatement(id);
    }
}
