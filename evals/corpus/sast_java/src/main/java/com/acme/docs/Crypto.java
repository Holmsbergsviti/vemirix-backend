package com.acme.docs;

import java.security.SecureRandom;
import java.util.Random;
import javax.crypto.Cipher;
import javax.net.ssl.HttpsURLConnection;
import javax.xml.parsers.DocumentBuilderFactory;

public final class Crypto {

    public static Cipher legacyCipher() throws Exception {
        return Cipher.getInstance("AES");
    }

    public static Cipher cipher() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    public static String resetToken() {
        String resetToken = Long.toHexString(new Random().nextLong());
        return resetToken;
    }

    public static String sessionId() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return java.util.HexFormat.of().formatHex(bytes);
    }

    public static int shuffleSeed() {
        return new Random().nextInt(100);
    }

    public static void trustEveryone() {
        HttpsURLConnection.setDefaultHostnameVerifier((hostname, session) -> true);
    }

    public static DocumentBuilderFactory parser() {
        return DocumentBuilderFactory.newInstance();
    }
}
