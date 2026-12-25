<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/** The forms attackers use to hide text in: percent-encoding and HTML character references. */
final class Decode
{
    private const NAMED = [
        'lt' => '<', 'gt' => '>', 'amp' => '&', 'quot' => '"', 'apos' => "'", 'colon' => ':', 'tab' => "\t", 'newline' => "\n",
        'lpar' => '(', 'rpar' => ')', 'sol' => '/', 'bsol' => '\\', 'equals' => '=', 'grave' => '`', 'nbsp' => "\u{A0}", 'semi' => ';',
        'comma' => ',', 'period' => '.', 'excl' => '!',
    ];
    private const NO_CHARACTER = "\u{FFFD}";

    /** &#106; &#x6A; &lt; &colon; ... as browsers read them: the semicolon may be missing. */
    public static function html(string $text): string
    {
        if (!str_contains($text, '&')) {
            return $text;
        }
        $decoded = preg_replace_callback('/&(?:#[xX]([0-9a-fA-F]{1,8})|#([0-9]{1,8})|([A-Za-z]{1,10}));?/', self::reference(...), $text);
        return $decoded ?? throw new TooMuch('character references');
    }

    /** @param array<int, string> $match */
    private static function reference(array $match): string
    {
        if (isset($match[3])) {
            return self::NAMED[strtolower($match[3])] ?? $match[0];
        }
        $code = isset($match[2]) ? (int) $match[2] : (int) hexdec($match[1]);
        return self::character($code);
    }

    private static function character(int $code): string
    {
        return match (true) {
            $code < 0x80 => chr($code),
            $code < 0x800 => chr(0xC0 | $code >> 6) . chr(0x80 | $code & 0x3F),
            $code >= 0xD800 && $code <= 0xDFFF, $code > 0x10FFFF => self::NO_CHARACTER,
            $code < 0x10000 => chr(0xE0 | $code >> 12) . chr(0x80 | $code >> 6 & 0x3F) . chr(0x80 | $code & 0x3F),
            default => chr(0xF0 | $code >> 18) . chr(0x80 | $code >> 12 & 0x3F) . chr(0x80 | $code >> 6 & 0x3F) . chr(0x80 | $code & 0x3F),
        };
    }
}
