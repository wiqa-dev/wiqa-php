<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/**
 * Letters and numbers of every script, read from UTF-8 bytes. PCRE is not asked: its tables change with its version, and
 * it answers false for text that is not valid UTF-8, which must never read as "nothing found".
 */
final class Text
{
    public const DIGITS = '0123456789';
    public const WORD = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_';
    public const BLANKS = "\t\n\v\f\r ";

    /** Unicode blanks beyond ASCII (the property White_Space). */
    private const WIDE_BLANKS = [
        0x85 => true, 0xA0 => true, 0x1680 => true, 0x2000 => true, 0x2001 => true, 0x2002 => true, 0x2003 => true,
        0x2004 => true, 0x2005 => true, 0x2006 => true, 0x2007 => true, 0x2008 => true, 0x2009 => true, 0x200A => true,
        0x2028 => true, 0x2029 => true, 0x202F => true, 0x205F => true, 0x3000 => true,
    ];
    /** The same, for strtr(). The first is a control character too, and stays one. */
    private const PLAIN_BLANKS = [
        "\u{85}" => "\v", "\u{A0}" => ' ', "\u{1680}" => ' ', "\u{2000}" => ' ', "\u{2001}" => ' ', "\u{2002}" => ' ', "\u{2003}" => ' ',
        "\u{2004}" => ' ', "\u{2005}" => ' ', "\u{2006}" => ' ', "\u{2007}" => ' ', "\u{2008}" => ' ', "\u{2009}" => ' ', "\u{200A}" => ' ',
        "\u{2028}" => ' ', "\u{2029}" => ' ', "\u{202F}" => ' ', "\u{205F}" => ' ', "\u{3000}" => ' ',
    ];
    private const REMEMBERED = 4096;

    /** @var array<string, array{list<int>, list<int>}>|null */
    private static ?array $ranges = null;
    /** @var array<int, bool> */
    private static array $words = [];

    /**
     * The character at a byte that is not ASCII.
     *
     * @return array{int, int} its code point (-1 when the bytes are no character) and its length in bytes
     */
    public static function wide(string $text, int $at): array
    {
        $lead = ord($text[$at]);
        [$length, $code, $least] = match (true) {
            $lead >= 0xC2 && $lead <= 0xDF => [2, $lead & 0x1F, 0x80],
            $lead >= 0xE0 && $lead <= 0xEF => [3, $lead & 0x0F, 0x800],
            $lead >= 0xF0 && $lead <= 0xF4 => [4, $lead & 0x07, 0x10000],
            default => [0, 0, 0],
        };
        if ($length === 0 || $at + $length > strlen($text)) {
            return [-1, 1];
        }
        for ($i = 1; $i < $length; $i++) {
            $byte = ord($text[$at + $i]);
            if (($byte & 0xC0) !== 0x80) {
                return [-1, 1];
            }
            $code = ($code << 6) | ($byte & 0x3F);
        }
        $valid = $code >= $least && $code <= 0x10FFFF && ($code < 0xD800 || $code > 0xDFFF);
        return $valid ? [$code, $length] : [-1, 1];
    }

    /** The text with its blanks beyond ASCII written as plain ones. */
    public static function plainBlanks(string $text): string
    {
        return strtr($text, self::PLAIN_BLANKS);
    }

    public static function isWideBlank(int $code): bool
    {
        return isset(self::WIDE_BLANKS[$code]);
    }

    public static function isWideWord(int $code): bool
    {
        if (isset(self::$words[$code])) {
            return self::$words[$code];
        }
        if (count(self::$words) >= self::REMEMBERED) {
            self::$words = [];
        }
        return self::$words[$code] = self::within('word', $code);
    }

    public static function isWideNumber(int $code): bool
    {
        return self::within('number', $code);
    }

    /** Where the run of letters, digits and _ that starts at $at ends. */
    public static function wordEnd(string $text, int $at): int
    {
        $n = strlen($text);
        while (true) {
            $at += strspn($text, self::WORD, $at);
            if ($at >= $n || $text[$at] < "\x80") {
                return $at;
            }
            [$code, $length] = self::wide($text, $at);
            if (!self::isWideWord($code)) {
                return $at;
            }
            $at += $length;
        }
    }

    /** Where the run of numbers (٣ and ½ too) that starts at $at ends. */
    public static function numberEnd(string $text, int $at): int
    {
        $n = strlen($text);
        while (true) {
            $at += strspn($text, self::DIGITS, $at);
            if ($at >= $n || $text[$at] < "\x80") {
                return $at;
            }
            [$code, $length] = self::wide($text, $at);
            if (!self::isWideNumber($code)) {
                return $at;
            }
            $at += $length;
        }
    }

    /** Is the character that ends right before the byte $at a letter, a digit or _? */
    public static function wordBefore(string $text, int $at): bool
    {
        if ($at === 0) {
            return false;
        }
        if ($text[$at - 1] < "\x80") {
            return strspn($text, self::WORD, $at - 1, 1) === 1;
        }
        for ($start = $at - 2; $start >= 0 && $start >= $at - 4; $start--) {
            if ($text[$start] >= "\xC0") {
                [$code, $length] = self::wide($text, $start);
                return $start + $length === $at && self::isWideWord($code);
            }
        }
        return false;
    }

    private static function within(string $class, int $code): bool
    {
        self::$ranges ??= require __DIR__ . '/unicode.php';
        [$firsts, $lasts] = self::$ranges[$class];
        $low = 0;
        $high = count($firsts);
        while ($low < $high) {
            $middle = ($low + $high) >> 1;
            if ($lasts[$middle] < $code) {
                $low = $middle + 1;
            } else {
                $high = $middle;
            }
        }
        return isset($firsts[$low]) && $firsts[$low] <= $code;
    }
}
