<?php
/** @package Forge12Security */
namespace Forge12\Security\Core;

if (!defined('ABSPATH')) {
    exit;
}

/** Versioned authenticated encryption; purpose separates otherwise identical keys. */
final class Crypto
{
    public static function encrypt(string $plain, string $key, string $purpose): string
    {
        $nonce = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', hash('sha256', $key, true), OPENSSL_RAW_DATA, $nonce, $tag, $purpose, 16);
        if (false === $cipher) {
            throw new \RuntimeException('Could not encrypt security data.');
        }
        return 'f12:v1:' . base64_encode($nonce . $tag . $cipher);
    }

    public static function decrypt(string $sealed, string $key, string $purpose): ?string
    {
        if (!str_starts_with($sealed, 'f12:v1:')) {
            return null;
        }
        $raw = base64_decode(substr($sealed, 7), true);
        if (false === $raw || strlen($raw) < 28) {
            return null;
        }
        $plain = openssl_decrypt(substr($raw, 28), 'aes-256-gcm', hash('sha256', $key, true), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, 12, 16), $purpose);
        return false === $plain ? null : $plain;
    }
}
