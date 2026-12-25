<?php

declare(strict_types=1);

namespace Wiqa\Reply;

use Wiqa\Finding;
use Wiqa\Inputs;
use Wiqa\Visit;

/**
 * Open redirect: the app sends the visitor to another site that the request chose. A link to the real site then lands the
 * victim on a copy of it. The address is read the way a browser reads it, so //evil.com, /\evil.com, https:/\evil.com and
 * https://bank.com@evil.com all lead to evil.com. Redirects the app builds itself are never reported.
 */
final class Redirect
{
    private const KIND = 'open-redirect';
    private const SCRIPT = ['javascript', 'data', 'vbscript'];
    private const WEB = ['http', 'https', 'ws', 'wss', 'ftp'];
    private const SHORTEST_HOST = 3;

    public static function judge(Visit $visit, string $location): ?Finding
    {
        [$scheme, $host] = self::target(self::asBrowser($location));
        if ($scheme !== '' && in_array($scheme, self::SCRIPT, true)) {
            return self::typed($visit, "$scheme:") ? new Finding(self::KIND, 'response', 'script-scheme') : null;
        }
        if (strlen($host) < self::SHORTEST_HOST || self::isOwn($visit, $host)) {
            return null;
        }
        return self::typed($visit, $host) && !self::cameFrom($visit, $host) ? new Finding(self::KIND, 'response', 'other-site') : null;
    }

    /**
     * Is it only the page the visitor came from? Back to a login provider or a search page is no trap: nobody else can choose
     * that header for a visitor. What the address or the form names as well is still judged.
     */
    private static function cameFrom(Visit $visit, string $host): bool
    {
        $headers = $visit->facts->headers;
        $name = (string) preg_replace('/:\d+$/', '', $host);
        if (!str_contains(self::asBrowser($headers['referer'] ?? ''), $name)) {
            return false;
        }
        unset($headers['referer']);
        $inputs = Inputs::of($visit->facts->withHeaders($headers));
        foreach ([$inputs->strings(), $inputs->long(PHP_INT_MAX)] as $some) {
            foreach ($some as $text) {
                if (str_contains(self::asBrowser($text), $name)) {
                    return false;
                }
            }
        }
        return true;
    }

    /** What browsers drop from an address, and "\" read as "/". */
    private static function asBrowser(string $text): string
    {
        return strtolower(strtr(trim(str_replace(["\t", "\n", "\r"], '', $text), "\0..\x20"), '\\', '/'));
    }

    /** @return array{string, string} the scheme and the host with its port, '' for what is not there */
    private static function target(string $address): array
    {
        $scheme = preg_match('/^([a-z][a-z0-9+.\-]*):/', $address, $found) === 1 ? $found[1] : '';
        if ($scheme !== '' && !in_array($scheme, self::WEB, true)) {
            return [$scheme, ''];
        }
        $rest = $scheme === '' ? $address : substr($address, strlen($scheme) + 1);
        $slashes = strspn($rest, '/');
        if ($scheme === '' && $slashes < 2) {
            return ['', '']; // a path on this site
        }
        $place = substr($rest, $slashes, strcspn($rest, '/?#', $slashes));
        $at = strrpos($place, '@');
        return [$scheme, rtrim($at === false ? $place : substr($place, $at + 1), '.')];
    }

    private static function isOwn(Visit $visit, string $host): bool
    {
        $name = (string) preg_replace('/:\d*$/', '', $host);
        foreach (['host', 'x-forwarded-host'] as $header) {
            $own = strtolower(trim(explode(',', $visit->facts->headers[$header] ?? '')[0]));
            if ($own !== '' && ($own === $host || preg_replace('/:\d*$/', '', $own) === $name)) {
                return true;
            }
        }
        foreach ($visit->wiqa->options->redirectHosts as $allowed) {
            if ($name === ltrim($allowed, '.') || $host === $allowed || ($allowed[0] === '.' && str_ends_with($name, $allowed))) {
                return true;
            }
        }
        return false;
    }

    private static function typed(Visit $visit, string $part): bool
    {
        $part = (string) preg_replace('/:\d+$/', '', $part);
        return $visit->derived("redirect $part", static function (array $texts) use ($visit, $part): bool {
            foreach ([$texts, $visit->inputs()->long(PHP_INT_MAX)] as $some) {
                foreach ($some as $text) {
                    if (str_contains(self::asBrowser($text), $part)) {
                        return true;
                    }
                }
            }
            return false;
        });
    }
}
