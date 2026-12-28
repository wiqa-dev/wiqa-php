<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Door\Scan;
use Wiqa\Finding;
use Wiqa\Visit;

/**
 * Judges a text right before unserialize() makes objects of it: one that the visitor sent, as it came or in base64, hex or
 * compressed. The app's own cache and sessions never fire, nor a call that says which classes it allows.
 */
final class DataGuard
{
    private const MOST_DECODING = 2;
    private const MOST_UNPACKED = 8_000_000;
    private const SHORTEST = 8;
    private const FILE_START = 1_048_576;
    /** A text longer than this is known by its beginning. */
    private const KNOWN_BY = 524_288;

    /** @param mixed $options what unserialize() is given after the text */
    public static function check(string $data, mixed $options = null): void
    {
        $allowed = is_array($options) ? $options['allowed_classes'] ?? true : true;
        if ($allowed !== true || preg_match(Scan::OBJECT, $data) === 0) {
            return;
        }
        Visit::judge('data', static function (Visit $visit) use ($data): void {
            if (self::isSent($visit, $data)) {
                $visit->handle(new Finding('unsafe-deserialization', 'unserialize', 'php-object'));
            }
        });
    }

    private static function isSent(Visit $visit, string $data): bool
    {
        $holds = static fn (string $text): bool => str_contains($text, $data);
        if (array_filter($visit->inputs()->strings(), $holds) !== [] || array_filter($visit->derived('payloads', static fn (): array => self::payloads($visit)), $holds) !== []) {
            return true;
        }
        $start = substr($data, 0, self::KNOWN_BY);
        foreach ($visit->sent() as $facts) {
            foreach ($facts->files as $file) {
                $stream = $file->stream();
                if ($stream !== null) {
                    $text = (string) stream_get_contents($stream, self::FILE_START);
                    fclose($stream);
                    if (str_contains($text, $start)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** @return list<string> all that was sent, byte for byte, and what decoding makes of it */
    private static function payloads(Visit $visit): array
    {
        $texts = [];
        $add = static function (string $text, int $decoded) use (&$add, &$texts): void {
            if (strlen($text) < self::SHORTEST) {
                return;
            }
            $texts[] = $text;
            if ($decoded < self::MOST_DECODING) {
                foreach (self::decoded($text) as $form) {
                    $add($form, $decoded + 1);
                }
            }
        };
        foreach ($visit->sent() as $facts) {
            $sent = [$facts->query, $facts->bodies(), $facts->cookies, $facts->text];
            array_walk_recursive($sent, static function (mixed $one) use ($add): void {
                if (is_string($one)) {
                    $add($one, 0);
                }
            });
        }
        return $texts;
    }

    /** @return iterable<string> */
    private static function decoded(string $text): iterable
    {
        if (str_contains($text, '%')) {
            yield rawurldecode($text);
        }
        $compact = trim($text);
        if (preg_match('~^[A-Za-z0-9+/_-]++={0,2}$~D', $compact) === 1) {
            yield (string) base64_decode(strtr($compact, '-_', '+/'));
            if (strlen($compact) % 2 === 0 && ctype_xdigit($compact)) {
                yield (string) hex2bin($compact);
            }
        }
        if (function_exists('gzuncompress') && in_array($text[0], ["\x78", "\x1f"], true)) {
            yield (string) ($text[0] === "\x78" ? @gzuncompress($text, self::MOST_UNPACKED) : @gzdecode($text, self::MOST_UNPACKED));
        }
    }
}
