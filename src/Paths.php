<?php

declare(strict_types=1);

namespace Wiqa;

/**
 * Paths where everything, or only the named checks, is logged and refuses nothing:
 * ['/webhooks/github' => 'monitor', '/admin/posts/*' => ['xss']]. "*" stands for one part of the path. A path written in any other
 * way than it is declared is not the declared one.
 */
final readonly class Paths
{
    /** The checks that refuse a request, so that a path can be spared them. The others only ever log. */
    public const REFUSING = ['brute-force', 'command-injection', 'cross-site-request', 'error-leak', 'idor', 'js-injection', 'malicious-upload',
        'mass-assignment', 'nosql-injection', 'nosql-operator', 'open-redirect', 'oversized-input', 'path-traversal', 'regex-dos',
        'second-order-injection', 'sql-injection', 'ssrf', 'template-injection', 'unsafe-deserialization', 'xml-external-entity', 'xss'];
    /** What a browser leaves as it is in a path and rawurlencode() does not. */
    private const LEFT_ALONE = ['%21' => '!', '%27' => "'", '%28' => '(', '%29' => ')', '%2A' => '*'];

    /** @var list<array{list<string>, list<string>|null}> the parts of a path, and the checks it is spared: null for all */
    private array $rules;

    /** @param array<mixed> $paths */
    public function __construct(array $paths)
    {
        $rules = [];
        foreach ($paths as $path => $what) {
            if (!is_string($path) || !str_starts_with($path, '/') || !($what === 'monitor' || (is_array($what) && $what !== []))) {
                throw new \InvalidArgumentException("paths looks like ['/webhooks/github' => 'monitor', '/admin/posts/*' => ['xss']], got " . json_encode([$path => $what]));
            }
            foreach (is_array($what) ? $what : [] as $kind) {
                if (!in_array($kind, self::REFUSING, true)) {
                    throw new \InvalidArgumentException('paths: there is no check ' . json_encode($kind) . ' to turn off. The checks are ' . implode(', ', self::REFUSING));
                }
            }
            $rules[] = [self::parts($path), is_array($what) ? array_values($what) : null];
        }
        $this->rules = $rules;
    }

    /** @return list<string>|null the checks that only log on this path, or null when all of them do */
    public function spared(string $path): ?array
    {
        $spared = [];
        $given = $this->rules === [] ? [] : self::parts($path);
        foreach ($this->rules as [$parts, $kinds]) {
            if (!self::fits($parts, $given)) {
                continue;
            }
            if ($kinds === null) {
                return null;
            }
            array_push($spared, ...$kinds);
        }
        return $spared;
    }

    /** @return list<string> */
    private static function parts(string $path): array
    {
        return explode('/', strlen($path) > 1 && $path[-1] === '/' ? substr($path, 0, -1) : $path);
    }

    /**
     * @param list<string> $declared
     * @param list<string> $given
     */
    private static function fits(array $declared, array $given): bool
    {
        if (count($declared) !== count($given)) {
            return false;
        }
        foreach ($declared as $i => $part) {
            if ($part === '*' ? !self::isOnePart($given[$i]) : $part !== $given[$i] && self::encoded($part) !== $given[$i]) {
                return false;
            }
        }
        return true;
    }

    /** "/منتجات" arrives percent-encoded. ASCII that arrives so was written in another way than declared. */
    private static function encoded(string $part): string
    {
        return preg_match('/[\x80-\xFF]/', $part) === 1 ? strtr(rawurlencode($part), self::LEFT_ALONE) : $part;
    }

    /** Nothing a server or a proxy could read as more than one part, or as none. */
    private static function isOnePart(string $part): bool
    {
        $text = rawurldecode($part);
        return $text !== '' && $text !== '.' && $text !== '..' && preg_match('~^[^/\\\\%;?#\x00-\x1F]+$~Du', $text) === 1;
    }
}
