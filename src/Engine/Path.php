<?php

declare(strict_types=1);

namespace Wiqa\Engine;

use Wiqa\Finding;

/**
 * Path traversal: a file path from the user that leaves the folder the app meant (../../.env), an absolute path the user
 * chose outright (/etc/passwd), or a NUL byte that cuts a name short. The same rules as src/path.rs of the Rust engine.
 */
final class Path
{
    private const KIND = 'path-traversal';
    /** No system opens a longer path; one is only a way to make the check slow, or to hide a ".." in. */
    private const LONGEST = 40_000;
    private const WORKING_FOLDER = "\0cwd";

    /**
     * User strings that look like a path trick, as sent and percent-decoded.
     *
     * @param list<string> $texts
     * @return list<string>
     */
    public static function suspects(array $texts): array
    {
        $found = [];
        foreach ($texts as $text) {
            foreach (str_contains($text, '%') ? [$text, rawurldecode($text)] : [$text] as $form) {
                if (self::isSuspect($form)) {
                    $found[$form] = true;
                }
            }
        }
        return array_map(strval(...), array_keys($found));
    }

    /**
     * @param string $path what the app is about to open
     * @param list<string> $suspects from suspects()
     */
    public static function check(string $path, array $suspects): ?Finding
    {
        $length = strlen($path);
        $first = [];
        foreach ($suspects as $user) {
            if (strlen($user) <= $length && ($at = strpos($path, $user)) !== false) {
                $first[] = [$user, $at];
            }
        }
        if ($first === []) {
            return null;
        }
        if ($length > self::LONGEST) {
            return new Finding(self::KIND, 'file', 'dot-dot');
        }
        [$places, $end] = self::folders($path);
        $whole = null;
        foreach ($first as [$user, $at]) {
            if (str_contains($user, "\0")) {
                return new Finding(self::KIND, 'file', 'null-byte');
            }
            if ($at === 0) {
                if (in_array('..', self::segments($user), true)) {
                    return new Finding(self::KIND, 'file', 'dot-dot');
                }
                // the user chose the whole path; a value that is only the start of it is not enough
                if (trim($user, '/\\~') !== '' && ($whole ??= self::resolve($path)) === self::resolve($user)) {
                    return new Finding(self::KIND, 'file', 'absolute-path');
                }
            } elseif (!self::staysInside($path, $at, $places, $end)) {
                return new Finding(self::KIND, 'file', str_contains($user, '..') ? 'dot-dot' : 'absolute-path');
            }
        }
        return null;
    }

    private static function isSuspect(string $text): bool
    {
        if ($text === '') {
            return false;
        }
        return str_contains("/\\~", $text[0]) || str_contains($text, "\0") || self::hasDrive($text)
            || (str_contains($text, '..') && in_array('..', self::segments($text), true));
    }

    private static function hasDrive(string $text): bool
    {
        return preg_match('~^[A-Za-z]:[/\\\\]~', $text) === 1;
    }

    private static function isAbsolute(string $path): bool
    {
        return ($path !== '' && ($path[0] === '/' || $path[0] === '\\')) || self::hasDrive($path);
    }

    /** @return list<string> */
    private static function segments(string $text): array
    {
        return explode('/', strtr($text, '\\', '/'));
    }

    /**
     * Absolute, without "." and "..". A relative path hangs off a stand-in for the working folder, so that a ".." past it shows.
     *
     * @return list<string>
     */
    private static function resolve(string $path): array
    {
        $out = self::isAbsolute($path) ? [] : [self::WORKING_FOLDER];
        foreach (self::segments($path) as $i => $name) {
            if ($name === '..') {
                array_pop($out);
            } elseif ($name !== '' && $name !== '.') {
                $out[] = $i === 0 && self::hasDrive($path) ? strtolower($name) : $name;
            }
        }
        return $out;
    }

    /**
     * Where a path stands at each of its separators, worked out once: a request may hold thousands of values that end there.
     *
     * @return array{array<int, array{int, int}>, list<int>} by the place of a separator: how many folders are above it and the
     *     number of the last; and the numbers of the folders the whole path ends in
     */
    private static function folders(string $path): array
    {
        [$numbers, $stack, $places] = [[], [], []];
        $enter = static function (string $name) use (&$numbers, &$stack): void {
            $key = (end($stack) ?: 0) . '/' . $name;
            $stack[] = $numbers[$key] ??= count($numbers) + 1;
        };
        if (!self::isAbsolute($path)) {
            $enter(self::WORKING_FOLDER);
        }
        $from = 0;
        foreach (self::segments($path) as $i => $name) {
            if ($name === '..') {
                array_pop($stack);
            } elseif ($name !== '' && $name !== '.') {
                $enter($i === 0 && self::hasDrive($path) ? strtolower($name) : $name);
            }
            $from += strlen($name);
            $places[$from] = [count($stack), end($stack) ?: 0];
            $from++;
        }
        return [$places, $stack];
    }

    /**
     * Does the path end inside the folder that the part before $at names?
     *
     * @param array<int, array{int, int}> $places
     * @param list<int> $end
     */
    private static function staysInside(string $path, int $at, array $places, array $end): bool
    {
        $separator = strrpos(strtr(substr($path, 0, $at), '\\', '/'), '/');
        if ($separator === false) {
            return !self::isAbsolute($path) && ($end[0] ?? 0) === 1; // the working folder was entered first
        }
        [$depth, $folder] = $places[$separator];
        return $depth === 0 || ($end[$depth - 1] ?? 0) === $folder;
    }
}
