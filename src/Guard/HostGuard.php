<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Engine\Hosts;
use Wiqa\Facts;
use Wiqa\Finding;
use Wiqa\Inputs;
use Wiqa\Visit;

/**
 * Judges where a connection leads: a host the user named that is an address inside the server's own network (SSRF). It is judged
 * by the address it stands for, so 2130706433, 0x7f.1 and a public name that points at 127.0.0.1 are caught alike. Addresses
 * the app chose itself are never reported.
 */
final class HostGuard
{
    private const PORTS = ['http' => 80, 'ws' => 80, 'https' => 443, 'wss' => 443, 'ftp' => 21];
    /** A whole URL after the first word: "see http://127.0.0.1:3000/x" */
    private const QUOTED_URL = '~(?!^)(?:https?|wss?|ftp)://\S+~i';
    private const ALONE = '/^\[?[\w.:-]+\]?$/D';

    /**
     * @param bool $followed a site the user named sent the app here
     * @param string|null $fixed the address the app itself chose for this name: the client connects there without asking
     * @return array{string, int, list<string>}|null the host, the port and its addresses when the user named it: connect to these,
     *     if there are any, since the name may lead elsewhere when it is asked for again
     */
    public static function checkUrl(string $url, bool $followed = false, ?string $fixed = null): ?array
    {
        $parts = parse_url(strtr(trim($url), '\\', '/'));
        $scheme = strtolower($parts['scheme'] ?? '');
        if (!isset($parts['host']) || Visit::current() === null) {
            return null;
        }
        [$host, $port] = [Hosts::clean(rawurldecode($parts['host'])), $parts['port'] ?? self::PORTS[$scheme] ?? 0];
        $addresses = null;
        Visit::judge('host', static function (Visit $visit) use ($host, $port, $followed, $fixed, &$addresses): void {
            if (!$followed && !isset(self::named($visit, 'all')[$host])) {
                return;
            }
            if (self::isDeclared($visit, $host, $port) || (!$followed && self::isOnlyMentioned($visit, $host, $port))) {
                return;
            }
            if ($fixed !== null) {
                $addresses = [$fixed];
                return;
            }
            // asked once: a name that does not exist can take many seconds
            $addresses = $visit->derived("addresses $host", static fn (): array => self::addresses($host));
            foreach ($addresses as $address) {
                $inside = Hosts::inside($address);
                if ($inside !== null) {
                    $visit->handle(new Finding('ssrf', 'outbound', $inside));
                    return;
                }
            }
        });
        if ($addresses === null) {
            return null;
        }
        // where nothing is stopped, the client finds its own way as it would without Wiqa
        $stops = Visit::current()->blocks() && !Visit::current()->spares('ssrf');
        return [$host, $port, $stops ? $addresses : []];
    }

    /**
     * An address as the app wrote it, for whatever opens it. file_get_contents() takes files and php:// too, so what names no
     * scheme of the network is judged as a path as well; curl takes a host without a scheme.
     */
    public static function checkAddress(string $address): void
    {
        $address = trim($address);
        if (preg_match('~^(?:https?|wss?|ftps?)://~i', $address) !== 1) {
            PathGuard::check($address);
        }
        if (preg_match('~^(?:file|php|data):~i', $address) !== 1) {
            self::checkHost($address);
        }
    }

    /** curl and the sockets take a host without a scheme too. */
    public static function checkHost(string $address): void
    {
        $host = filter_var($address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false ? $address : "[$address]";
        self::checkUrl(str_contains($address, '://') ? $address : "http://$host");
    }

    /**
     * @param array<mixed> $services
     * @return array<string, true>
     */
    public static function declared(array $services): array
    {
        $found = [];
        foreach ($services as $service) {
            if (!is_string($service) || preg_match('/^(\[[0-9a-f:.]+\]|[^:\/\s@?#]+):(\d{1,5})$/iD', $service, $parts) !== 1) {
                throw new \InvalidArgumentException("internalHosts needs a host and a port, such as '10.0.0.5:9100', got " . json_encode($service));
            }
            $found[Hosts::clean($parts[1]) . ':' . (int) $parts[2]] = true;
        }
        return $found;
    }

    /** An internal service users may name, when the address was sent alone: in a URL the path would be the user's too. */
    private static function isDeclared(Visit $visit, string $host, int $port): bool
    {
        return isset($visit->wiqa->options->internalHosts["$host:$port"]) && !isset(self::named($visit, 'urls')[$host]);
    }

    /**
     * A sentence that quotes a URL ("it fails at http://127.0.0.1:3000/x") counts only for the ports it mentions: the app's own
     * call to a service on the same host is not the user's.
     */
    private static function isOnlyMentioned(Visit $visit, string $host, int $port): bool
    {
        if ($port === 0 || isset(self::named($visit, 'whole')[$host])) {
            return false;
        }
        $ports = [];
        foreach (self::texts($visit) as $text) {
            if (preg_match('/\s/', $text) !== 1) {
                continue;
            }
            $text = strtolower((string) preg_replace('/[\t\r\n]+/', '', $text));
            preg_match_all('/:\s*(\d{1,5})/', $text, $found);
            $ports += array_fill_keys(array_map(intval(...), $found[1]), true);
            foreach (self::PORTS as $scheme => $meant) {
                $ports += str_contains($text, "$scheme:") ? [$meant => true] : [];
            }
        }
        return !isset($ports[$port]);
    }

    /** @return array<string, true> hosts in what the user sent */
    private static function named(Visit $visit, string $which): array
    {
        return $visit->derived("hosts $which", static function () use ($visit, $which): array {
            $texts = self::texts($visit);
            return Hosts::named(match ($which) {
                'urls' => array_filter($texts, static fn (string $text): bool => preg_match(self::ALONE, $text) !== 1),
                'whole' => array_map(static fn (string $text): string => preg_match('/\s/', $text) === 1
                    ? (string) preg_replace(self::QUOTED_URL, ' ', $text) : $text, $texts),
                default => $texts,
            });
        });
    }

    /**
     * Without headers and cookies: a browser writes the site's own address in some of them, which the app may well call.
     *
     * @return list<string>
     */
    private static function texts(Visit $visit): array
    {
        return $visit->derived('typed', static function () use ($visit): array {
            $texts = [];
            foreach ($visit->sent() as $facts) {
                $typed = Inputs::of(new Facts(path: $facts->path, query: $facts->query, body: $facts->body, target: $facts->target, text: $facts->text, pairs: $facts->pairs, form: $facts->form));
                array_push($texts, ...$typed->strings(), ...$typed->plain());
            }
            return $texts;
        });
    }

    /** @return list<string> where a client that is given this host connects to */
    private static function addresses(string $host): array
    {
        $plain = self::plainLetters($host);
        // 2130706433 and 0177.0.0.1 are addresses to curl, and some have two readings
        $found = array_values(array_filter(array_map(strval(...), array_keys(Hosts::named(["http://$plain/"]))),
            static fn (string $one): bool => filter_var($one, FILTER_VALIDATE_IP) !== false));
        if ($found !== []) {
            return $found;
        }
        if ($plain === '' || str_contains($plain, "\0")) {
            return []; // no name of a host, and an error in newer versions of PHP
        }
        $found = @gethostbynamel($plain) ?: [];
        foreach (@dns_get_record($plain, DNS_AAAA) ?: [] as $record) {
            $found[] = $record['ipv6'];
        }
        return $found;
    }

    /** Full-width digits and dots of other scripts, as clients read them in a host. */
    private static function plainLetters(string $host): string
    {
        if (preg_match('/[\x80-\xFF]/', $host) !== 1) {
            return $host;
        }
        $host = class_exists(\Normalizer::class) ? (\Normalizer::normalize($host, \Normalizer::FORM_KC) ?: $host) : $host;
        $host = (string) preg_replace_callback('/\xEF[\xBC\xBD][\x80-\xBF]/', static function (array $found): string {
            $code = (ord($found[0][1]) & 0x3F) << 6 | (ord($found[0][2]) & 0x3F);
            return $code >= 0xF01 && $code <= 0xF5E ? chr($code - 0xEE0) : $found[0];
        }, $host);
        $host = strtolower(str_replace(["\u{3002}", "\u{FF61}", "\u{AD}", "\u{200B}", "\u{2060}"], ['.', '.', '', '', ''], $host));
        return $host !== '' && function_exists('idn_to_ascii') ? (idn_to_ascii($host) ?: $host) : $host;
    }
}
