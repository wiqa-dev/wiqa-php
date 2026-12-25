<?php

declare(strict_types=1);

namespace Wiqa\Door;

use Wiqa\Facts;
use Wiqa\Finding;

/**
 * Cross-site requests (CSRF): another site making a signed-in user's browser change something here. A finding needs a method
 * that changes things, this site's cookies and no Authorization header, and the browser itself saying that the request came
 * from another site. Calls between servers, mobile apps, your own subdomains and old browsers that say nothing are not judged.
 */
final class CrossSite
{
    private const CHANGING = ['POST', 'PUT', 'PATCH', 'DELETE'];
    private const KIND = 'cross-site-request';

    /** @param list<string> $trusted hosts */
    public static function check(Facts $facts, array $trusted): ?Finding
    {
        $headers = $facts->headers;
        $cookies = $facts->cookies !== [] || ($headers['cookie'] ?? '') !== '';
        if (!$cookies || ($headers['authorization'] ?? '') !== '' || !in_array(strtoupper($facts->method), self::CHANGING, true)) {
            return null;
        }
        $origin = $headers['origin'] ?? '';
        $from = $origin === '' || $origin === 'null' ? '' : self::host($origin);
        if ($from !== '' && in_array($from, $trusted, true)) {
            return null;
        }
        $site = strtolower($headers['sec-fetch-site'] ?? '');
        if ($site !== '') {
            return $site === 'cross-site' ? new Finding(self::KIND, 'browser', 'cross-site') : null;
        }
        $own = self::host($headers['host'] ?? '');
        return $from !== '' && $own !== '' && self::site($from) !== self::site($own) ? new Finding(self::KIND, 'browser', 'foreign-origin') : null;
    }

    /**
     * @param array<mixed> $origins 'https://pay.example.com' or 'pay.example.com'
     * @return list<string>
     */
    public static function hosts(array $origins): array
    {
        return array_values(array_filter(array_map(static fn (mixed $origin): string => self::host((string) $origin), $origins)));
    }

    private static function host(string $value): string
    {
        $value = strtolower(trim($value));
        $value = str_contains($value, '://') ? (string) parse_url($value, PHP_URL_HOST) : (string) preg_replace('/:\d*$/', '', $value);
        return trim($value, '[]');
    }

    /** About what one owner has: app.shop.com and api.shop.com are one site. */
    private static function site(string $host): string
    {
        return implode('.', array_slice(explode('.', $host), -2));
    }
}
