package com.acme.billing;

import java.io.InputStream;
import java.net.URL;
import org.springframework.stereotype.Service;

@Service
public class WebhookService {

    public String ping(String callbackUrl) {
        try (InputStream in = new URL(callbackUrl).openStream()) {
            return new String(in.readAllBytes());
        } catch (Exception e) {
            return "unreachable";
        }
    }
}
