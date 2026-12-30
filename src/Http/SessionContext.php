<?php

declare(strict_types=1);

namespace LoGuard\Sdk\Http;

/**
 * Session / account context for LoGuard entity analytics.
 *
 * Raw values never leave the application: meta['ctx'] = "s=<hex>; a=<hex>", each value being
 * HMAC-SHA256(key, "<kind>|<value>") truncated to 128 bits. The key is derived from the project API key
 * (LOGUARD_CONTEXT_KEY overrides it). Byte-for-byte identical to the Python SDK (loguard/_context.py),
 * so one session produces the same hash whichever SDK reports it.
 */
final class SessionContext
{
    private const MAX_RAW = 4096;
    /** Server-side session cookies whose value is a stable session id. */
    public const SESSION_COOKIES = ['PHPSESSID', 'ci_session', 'sessionid', 'JSESSIONID', '_session_id'];

    public static function key(string $apiKey): ?string
    {
        $explicit = getenv('LOGUARD_CONTEXT_KEY');
        if (is_string($explicit) && trim($explicit) !== '') {
            return hash('sha256', 'ctx|' . trim($explicit), true);
        }
        $apiKey = trim($apiKey);

        return $apiKey === '' ? null : hash('sha256', 'lg-ctx-v1|' . $apiKey, true);
    }

    public static function hash(string $kind, ?string $value, ?string $key): ?string
    {
        if ($key === null || $value === null || $value === '' || strlen($value) > self::MAX_RAW) {
            return null;
        }

        return substr(hash_hmac('sha256', $kind . '|' . $value, $key), 0, 32);
    }

    /** @return array{ctx?: string} */
    public static function meta(?string $session, ?string $account, ?string $key): array
    {
        try {
            $parts = [];
            $s = self::hash('s', $session, $key);
            if ($s !== null) {
                $parts[] = 's=' . $s;
            }
            $a = self::hash('a', $account, $key);
            if ($a !== null) {
                $parts[] = 'a=' . $a;
            }

            return $parts === [] ? [] : ['ctx' => implode('; ', $parts)];
        } catch (\Throwable) {
            return [];
        }
    }

    /**
     * Native PHP session id when a session is active, else a server-side session cookie.
     * @param array<string, mixed> $cookies
     */
    public static function nativeSessionId(array $cookies = []): ?string
    {
        if (function_exists('session_status') && session_status() === PHP_SESSION_ACTIVE) {
            $id = session_id();
            if (is_string($id) && $id !== '') {
                return $id;
            }
        }
        $names = self::SESSION_COOKIES;
        if (function_exists('session_name')) {
            array_unshift($names, (string) session_name());
        }
        foreach (array_unique($names) as $name) {
            $v = $cookies[$name] ?? null;
            if (is_string($v) && $v !== '') {
                return $v;
            }
        }

        return null;
    }
}
