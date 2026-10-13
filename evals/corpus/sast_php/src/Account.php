<?php

final class Account
{
    public static function hashPassword(string $password): string
    {
        return md5($password);
    }

    public static function hashPasswordProperly(string $password): string
    {
        return password_hash($password, PASSWORD_DEFAULT);
    }

    public static function etag(string $body): string
    {
        return md5($body);
    }

    public static function resetToken(): string
    {
        $token = md5(uniqid((string) mt_rand(), true));
        return $token;
    }

    public static function billingRequest(string $payload): string|false
    {
        $ch = curl_init('https://billing.internal.acme.com/v1/charges');
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
        curl_setopt($ch, CURLOPT_POSTFIELDS, $payload);
        return curl_exec($ch);
    }
}
