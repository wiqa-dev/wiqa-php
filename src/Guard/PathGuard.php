<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Engine\Path;
use Wiqa\Finding;
use Wiqa\Visit;

/**
 * Judges a path right before the app opens it: text of the user that makes it leave the folder the app meant. Names like
 * "report.pdf", Arabic ones, or "a/../b" that stays inside never fire.
 */
final class PathGuard
{
    private const KIND = 'path-traversal';
    /** \\?\C:\... and //./C:/... name the same file as C:\... */
    private const LONG_PREFIX = '~^[\\\\/]{2}[?.][\\\\/]~';
    /** What PHP opens besides files. http and ftp lead to a host, which HostGuard judges. */
    private const WRAPPED = '~^\s*(php|phar|data|zip|zlib|compress\.\w+|glob|expect|rar|ogg|ssh2(?:\.\w+)?|file):~i';
    private const ROOTED = '~^[\\\\/]|^[A-Za-z]:[\\\\/]~';

    public static function check(string ...$paths): void
    {
        Visit::judge('file', static function (Visit $visit) use ($paths): void {
            $suspects = $visit->derived('path', static fn (array $texts): array => Path::suspects($texts));
            foreach ($paths as $path) {
                if (self::isWrapped($visit, $path)) {
                    $visit->handle(new Finding(self::KIND, 'file', 'stream-wrapper'));
                }
                if ($suspects === []) {
                    continue;
                }
                $path = (string) preg_replace('~^file://~i', '', $path);
                $finding = Path::check($path, $suspects) ?? self::joined($path, $suspects) ?? self::chosen($path, $suspects);
                if ($finding !== null) {
                    $visit->handle($finding);
                }
            }
        });
    }

    /** Did the visitor choose how the path is opened: php://filter/resource=/etc/passwd, file:///etc/passwd, data:,<?php ... */
    private static function isWrapped(Visit $visit, string $path): bool
    {
        if (preg_match(self::WRAPPED, $path, $found) !== 1) {
            return false;
        }
        $chosen = $visit->derived('wrappers', static function (array $texts): array {
            $names = [];
            foreach ($texts as $text) {
                if (preg_match(self::WRAPPED, $text, $found) === 1) {
                    $names[strtolower($found[1])] = true;
                }
            }
            return $names;
        });
        return isset($chosen[strtolower($found[1])]);
    }

    /**
     * realpath() and the like make "/etc/passwd" of "uploads/../../etc/passwd", and the user's text is no longer in it. A value
     * that climbs out and whose rest ends the path is the same attack.
     *
     * @param list<string> $suspects
     */
    private static function joined(string $path, array $suspects): ?Finding
    {
        $path = '/' . strtr($path, '\\', '/');
        foreach ($suspects as $text) {
            $text = self::normal(strtr($text, '\\', '/'));
            $rest = preg_replace('~^(?:\.\./)+~', '', $text);
            if ($rest !== $text && $rest !== '' && $rest !== '..' && str_ends_with($path, "/$rest")) {
                return new Finding(self::KIND, 'file', 'dot-dot');
            }
        }
        return null;
    }

    /**
     * An absolute path of the user's that names the very file being opened, whatever became of its spelling.
     *
     * @param list<string> $suspects
     */
    private static function chosen(string $path, array $suspects): ?Finding
    {
        $target = self::canonical(trim($path)); // the texts of the visitor are kept without the blanks around them
        foreach ($suspects as $text) {
            if (preg_match(self::ROOTED, $text) !== 1 || trim($text, '/\\~.') === '') {
                continue;
            }
            $chosen = self::canonical($text);
            // without a drive (/Users/x) it is on whichever the folder is on
            $free = PHP_OS_FAMILY === 'Windows' && ($chosen[1] ?? '') !== ':' && ($target[1] ?? '') === ':';
            if ($chosen === ($free ? substr($target, 2) : $target)) {
                return new Finding(self::KIND, 'file', 'absolute-path');
            }
        }
        return null;
    }

    private static function canonical(string $path): string
    {
        $path = strtr((string) preg_replace(self::LONG_PREFIX, '', $path), '\\', '/');
        $path = (preg_match('~^[A-Za-z]:|^/~', $path) === 1 ? '' : strtr((string) getcwd(), '\\', '/') . '/') . $path;
        $path = rtrim(self::normal($path), '/') . ' ';
        return PHP_OS_FAMILY === 'Windows' ? strtolower($path) : $path;
    }

    private static function normal(string $path): string
    {
        $parts = [];
        foreach (explode('/', $path) as $i => $part) {
            if ($part === '..' && $parts !== [] && end($parts) !== '..' && end($parts) !== '') {
                array_pop($parts);
            } elseif ($part === '..' && $parts === ['']) {
                continue; // above the root is the root
            } elseif ($part !== '.' && ($part !== '' || $i === 0)) {
                $parts[] = $part;
            }
        }
        return implode('/', $parts);
    }
}
