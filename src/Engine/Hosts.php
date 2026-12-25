<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/**
 * Hosts a user named, and addresses that are inside. What a name resolves to decides, so spellings like 2130706433, 0x7f.1 or
 * a public name that points at 127.0.0.1 are caught the same way. The same rules as src/ssrf.rs of the Rust engine.
 */
final class Hosts
{
    private const SCHEMES = ['http:', 'https:', 'ws:', 'wss:', 'ftp:'];
    /** Dots of other scripts: a URL parser reads them as ".". */
    private const DOTS = ['.', "\u{3002}", "\u{FF0E}", "\u{FF61}"];
    private const AFTER_HOST = ':"\'<>(),;`|{}';
    private const MAPPED = "\0\0\0\0\0\0\0\0\0\0\xFF\xFF";
    private const NOT_GLOBAL_V4 = [
        '10.0.0.0' => 8, '172.16.0.0' => 12, '192.168.0.0' => 16, '0.0.0.0' => 8,
        '100.64.0.0' => 10, // carrier-grade NAT
        '192.0.0.0' => 24, '192.0.2.0' => 24, '198.18.0.0' => 15, '198.51.100.0' => 24, '203.0.113.0' => 24, '240.0.0.0' => 4,
    ];
    private const NOT_GLOBAL_V6 = [
        'fc00::' => 7, '2001:db8::' => 32, '2001::' => 23,
        '64:ff9b::' => 32, // NAT64: can reach IPv4 inside
        '100::' => 64, '::' => 16,
    ];

    /**
     * The host of any URL in the texts, an address, or a dotted name. Bare words never: the app's own "db" would then look like
     * the user's.
     *
     * @param iterable<string> $texts
     * @return array<string, true>
     */
    public static function named(iterable $texts): array
    {
        $hosts = [];
        foreach ($texts as $text) {
            self::read($text, $hosts);
        }
        return $hosts;
    }

    /** One spelling of a host as a client writes it. */
    public static function clean(string $host): string
    {
        $host = strtolower(rtrim(trim(trim($host), '[]'), '.'));
        return self::address($host) ?? $host;
    }

    /** Why an address is inside, or null for a public one. */
    public static function inside(string $address): ?string
    {
        $address = explode('%', $address, 2)[0];
        $bytes = filter_var($address, FILTER_VALIDATE_IP) === false ? false : inet_pton($address);
        if ($bytes === false) {
            return null;
        }
        if (strlen($bytes) === 16 && str_starts_with($bytes, self::MAPPED)) {
            $bytes = substr($bytes, 12);
        }
        return strlen($bytes) === 4 ? self::insideV4($bytes) : self::insideV6($bytes);
    }

    private static function insideV4(string $bytes): ?string
    {
        return match (true) {
            $bytes === "\xA9\xFE\xA9\xFE", $bytes === "\x64\x64\x64\xC8" => 'cloud-metadata',
            $bytes[0] === "\x7F" => 'loopback',
            str_starts_with($bytes, "\xA9\xFE") => 'link-local',
            $bytes === "\0\0\0\0" => 'unspecified',
            $bytes[0] >= "\xE0" && $bytes[0] <= "\xEF" => 'multicast',
            default => self::inAny($bytes, self::NOT_GLOBAL_V4) ? 'private-network' : null,
        };
    }

    private static function insideV6(string $bytes): ?string
    {
        return match (true) {
            $bytes === inet_pton('fd00:ec2::254') => 'cloud-metadata',
            $bytes === inet_pton('::1') => 'loopback',
            self::inAny($bytes, ['fe80::' => 10]) => 'link-local',
            $bytes === str_repeat("\0", 16) => 'unspecified',
            $bytes[0] === "\xFF" => 'multicast',
            default => self::inAny($bytes, self::NOT_GLOBAL_V6) ? 'private-network' : null,
        };
    }

    /** @param array<string, int> $networks */
    private static function inAny(string $bytes, array $networks): bool
    {
        foreach ($networks as $network => $bits) {
            $start = (string) inet_pton($network);
            $whole = $bits >> 3;
            $mask = 0xFF << (8 - ($bits & 7)) & 0xFF;
            if (strncmp($bytes, $start, $whole) === 0 && ($mask === 0 || (ord($bytes[$whole]) & $mask) === ord($start[$whole]))) {
                return true;
            }
        }
        return false;
    }

    /** @param array<string, true> $hosts */
    private static function read(string $text, array &$hosts): void
    {
        // URL parsers drop these wherever they are
        $text = self::trimmed(str_replace(["\t", "\n", "\r"], '', $text));
        if ($text === '') {
            return;
        }
        for ($at = strpos($text, '://'); $at !== false; $at = strpos($text, '://', $at)) {
            $at += 3;
            $start = $at + strspn($text, '/\\', $at);
            self::add(self::authority($text, $start, true)[0], $hosts);
            $end = $start + self::untilEnd($text, $start, true);
            if ($end < strlen($text) && !str_contains('/\\?#', $text[$end])) {
                self::add(self::authority($text, $start, false)[0], $hosts); // "http://a b@10.0.0.1/" is valid
            }
        }
        if (str_contains('/\\', $text[0])) {
            if (str_contains('/\\', $text[1] ?? ' ')) {
                self::add(self::authority($text, strspn($text, '/\\'), false)[0], $hosts);
            }
            return;
        }
        // "http:10.0.0.1" and "http:/10.0.0.1" are read as "http://10.0.0.1"
        foreach (self::SCHEMES as $scheme) {
            if (strncasecmp($text, $scheme, strlen($scheme)) === 0) {
                self::add(self::authority($text, strlen($scheme) + strspn($text, '/\\', strlen($scheme)), false)[0], $hosts);
                return;
            }
        }
        // No scheme: the app may put one in front. An email address names a host only with an address, a port or a path.
        [$host, $user, $port, $rest] = self::authority($text, 0, false);
        if (self::hasBlank($host)) {
            return;
        }
        $plain = strtolower(rtrim(trim($host, '[]'), '.'));
        $local = $plain === 'localhost' || str_ends_with($plain, '.localhost');
        $dotted = str_replace([...self::DOTS, '%'], '', $plain) !== $plain;
        if ($local || $port || ($dotted && (!$user || $rest)) || self::address($plain) !== null || self::number($plain) !== null) {
            self::add($host, $hosts);
        }
    }

    /**
     * What stands in "user:password@host:port/path" from $from on.
     *
     * @param bool $inText the URL stands in a sentence, so a blank ends it
     * @return array{string, bool, bool, bool} the host; is there a user, a port, anything after?
     */
    private static function authority(string $text, int $from, bool $inText): array
    {
        $length = self::untilEnd($text, $from, $inText);
        $place = substr($text, $from, $length);
        $at = strrpos($place, '@');
        if ($at !== false) {
            $place = substr($place, $at + 1);
        }
        $close = $place !== '' && $place[0] === '[' ? strpos($place, ']') : false;
        if ($close !== false) {
            [$host, $after] = [substr($place, 1, $close - 1), substr($place, $close + 1)];
        } elseif (substr_count($place, ':') > 1 && filter_var($place, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            [$host, $after] = [$place, '']; // an IPv6 address without its brackets
        } else {
            $end = strcspn($place, self::AFTER_HOST);
            [$host, $after] = [substr($place, 0, $end), substr($place, $end)];
        }
        return [$host, $at !== false, preg_match('/^:\d{1,5}$/D', $after) === 1, $from + $length < strlen($text)];
    }

    private static function untilEnd(string $text, int $from, bool $inText): int
    {
        if (!$inText) {
            return strcspn($text, '/\\?#', $from);
        }
        $length = strcspn($text, '/\\?#' . Text::BLANKS, $from);
        for ($at = $from; ($at += strcspn($text, "\xC2\xE1\xE2\xE3", $at)) < $from + $length; $at++) {
            if (Text::isWideBlank(Text::wide($text, $at)[0])) {
                return $at - $from;
            }
        }
        return $length;
    }

    /**
     * Every spelling a client may connect with.
     *
     * @param array<string, true> $hosts
     */
    private static function add(string $host, array &$hosts): void
    {
        $plain = strtolower(rtrim(trim(self::withoutBlanks($host), '[]'), '.'));
        if ($plain === '' || self::hasBlank($plain)) {
            return;
        }
        if (str_contains($plain, '%')) {
            self::add(str_replace('%', '', rawurldecode($plain)), $hosts);
            $address = self::address(explode('%', $plain, 2)[0]);
            if ($address !== null && str_contains($plain, ':')) {
                $hosts[$address] = true; // fe80::1%eth0
            }
        }
        $address = self::address($plain) ?? self::number($plain);
        if ($address !== null) {
            $hosts[$address] = true;
            // a resolver may read "010" as eight or as ten
            $decimal = str_contains($plain, ':') ? null : self::address((string) preg_replace('/(?<![0-9])0+(?=[0-9])/', '', $plain));
            if ($decimal !== null) {
                $hosts[$decimal] = true;
            }
        }
        $hosts[$plain] = true;
    }

    /** An address in its one spelling, or null: an IPv4 address inside an IPv6 one is itself. */
    private static function address(string $host): ?string
    {
        if (filter_var($host, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $bytes = (string) inet_pton($host);
        return (string) inet_ntop(strlen($bytes) === 16 && str_starts_with($bytes, self::MAPPED) ? substr($bytes, 12) : $bytes);
    }

    /** 127.1, 2130706433, 0x7f.0.0.1, 0177.0.0.1: numbers that a resolver or a URL parser turns into an address. */
    private static function number(string $host): ?string
    {
        $parts = explode('.', $host);
        $last = count($parts) - 1;
        if ($last > 3) {
            return null;
        }
        $address = 0;
        foreach ($parts as $i => $part) {
            $number = match (true) {
                $part === '0x' => 0,
                preg_match('/^0x0*[0-9a-f]{1,8}$/D', $part) === 1 => (int) hexdec(substr($part, 2)),
                preg_match('/^00*[0-7]{0,11}$/D', $part) === 1 => (int) octdec($part),
                preg_match('/^[1-9][0-9]{0,10}$/D', $part) === 1 => (int) $part,
                default => null,
            };
            $bytes = $i === $last ? 4 - $i : 1; // the last number fills whatever is left
            if ($number === null || $number >= 1 << (8 * $bytes)) {
                return null;
            }
            $address = $address << (8 * $bytes) | $number;
        }
        return long2ip($address);
    }

    private static function hasBlank(string $text): bool
    {
        return strpbrk(Text::plainBlanks($text), Text::BLANKS) !== false;
    }

    /** Without the blanks and control characters around it, as URL parsers read it. */
    private static function trimmed(string $text): string
    {
        do {
            $before = $text;
            $text = self::withoutBlanks(trim($text, "\0..\x20"));
        } while ($text !== $before);
        return $text;
    }

    private static function withoutBlanks(string $text): string
    {
        $text = trim($text, Text::BLANKS);
        if ($text === '' || ($text[0] < "\x80" && $text[-1] < "\x80")) {
            return $text;
        }
        for ($from = 0, $n = strlen($text); $from < $n; $from += $length) {
            [$code, $length] = $text[$from] < "\x80" ? [0, 1] : Text::wide($text, $from);
            if (!Text::isWideBlank($code) && !str_contains(Text::BLANKS, $text[$from])) {
                break;
            }
        }
        return self::withoutEnd(substr($text, $from));
    }

    private static function withoutEnd(string $text): string
    {
        for ($end = strlen($text); $end > 0; $end -= $length) {
            $length = str_contains(Text::BLANKS, $text[$end - 1]) ? 1 : 0;
            for ($from = max(0, $end - 3); $length === 0 && $from < $end - 1; $from++) {
                [$code, $width] = Text::wide($text, $from);
                $length = $from + $width === $end && Text::isWideBlank($code) ? $width : 0;
            }
            if ($length === 0) {
                break;
            }
        }
        return substr($text, 0, $end);
    }
}
