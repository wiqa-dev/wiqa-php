<?php

declare(strict_types=1);

namespace Wiqa;

/** The spellings that apps store and search by, as tables for strtr(). The same as in forms.rs in the engine. */
final class Spelling
{
    /** A text without any of these holds no sign of ascii(), or of unmarked(): most Arabic text is known at once. */
    private const MAY_BE_ASCII = '/[\xC2\xCA\xDB\xE2\xE3\xEF]|\xD9[\xA0-\xA9]/';
    private const MAY_BE_MARKED = '/[\xC3-\xC5\xCC\xCD\xE2\xEF]|\xD9[\x80\x8B-\x9F\xB0]/';
    /** The changes that are small, each made or not after the two above. */
    private const LETTERS = [
        ["\u{622}" => "\u{627}", "\u{623}" => "\u{627}", "\u{625}" => "\u{627}", "\u{671}" => "\u{627}"],
        ["\u{649}" => "\u{64A}"],
        ["\u{629}" => "\u{647}"],
    ];
    public const CHANGES = 5;

    /** Full width signs, curly quotes, dashes, and Arabic and Persian digits as their ASCII ones. */
    public static function ascii(string $text): string
    {
        return preg_match(self::MAY_BE_ASCII, $text) === 1 ? strtr($text, self::table('ascii')) : $text;
    }

    /** One of the CHANGES, made. */
    public static function changed(string $text, int $change): string
    {
        return match ($change) {
            0 => self::ascii($text),
            1 => self::unmarked($text),
            default => strtr($text, self::LETTERS[$change - 2]),
        };
    }

    /** Without accents, Arabic vowels, the line that stretches a word, and signs without a width. */
    private static function unmarked(string $text): string
    {
        return preg_match(self::MAY_BE_MARKED, $text) === 1 ? strtr($text, self::table('unmarked')) : $text;
    }

    /** @return array<string, string> */
    private static function table(string $name): array
    {
        static $tables = null;
        return ($tables ??= require __DIR__ . '/spellings.php')[$name];
    }
}
