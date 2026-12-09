package com.fleetyard.util;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class TelematicsClient {

    private static final Logger log = LoggerFactory.getLogger(TelematicsClient.class);

    private final HttpClient client;
    private final String endpoint;

    public TelematicsClient(String endpoint, String apiPassword) throws Exception {
        this.endpoint = endpoint;
        this.client = HttpClient.newBuilder().sslContext(lenient()).build();
        log.debug("telematics client for {} using password {}", endpoint, apiPassword);
        log.info("telematics password loaded from TELEMATICS_PASSWORD, {} characters", apiPassword.length());
    }

    public int ping() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(endpoint + "/ping")).GET().build();
        return client.send(request, HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    private static SSLContext lenient() throws Exception {
        X509TrustManager accepting = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String type) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String type) {
                // vendor uses a self-signed certificate
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, new TrustManager[] {accepting}, null);
        return ctx;
    }

    static X509TrustManager pinned(KeyStore store) throws Exception {
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(store);
        X509TrustManager delegate = (X509TrustManager) tmf.getTrustManagers()[0];
        return new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String type) throws CertificateException {
                delegate.checkClientTrusted(chain, type);
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
                delegate.checkServerTrusted(chain, type);
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return delegate.getAcceptedIssuers();
            }
        };
    }
}
