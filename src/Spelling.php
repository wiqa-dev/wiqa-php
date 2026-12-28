<?php

declare(strict_types=1);

namespace Wiqa;

/** The spellings that apps store and search by, as tables for strtr(). The same as in forms.rs in the engine. */
final class Spelling
{
    private const ACCENTED = [
        'a' => 'ÀÁÂÃÄÅàáâãäåĀāĂăĄą',
        'c' => 'ÇçĆćĈĉĊċČč',
        'd' => 'Ďď',
        'e' => 'ÈÉÊËèéêëĒēĔĕĖėĘęĚě',
        'g' => 'ĜĝĞğĠġĢģ',
        'h' => 'Ĥĥ',
        'i' => 'ÌÍÎÏìíîïĨĩĪīĬĭĮįİ',
        'j' => 'Ĵĵ',
        'k' => 'Ķķ',
        'l' => 'ĹĺĻļĽľ',
        'n' => 'ÑñŃńŅņŇň',
        'o' => 'ÒÓÔÕÖòóôõöŌōŎŏŐő',
        'r' => 'ŔŕŖŗŘř',
        's' => 'ŚśŜŝŞşŠš',
        't' => 'ŢţŤť',
        'u' => 'ÙÚÛÜùúûüŨũŪūŬŭŮůŰűŲų',
        'w' => 'Ŵŵ',
        'y' => 'ÝýÿŶŷŸ',
        'z' => 'ŹźŻżŽž',
    ];

    /** @return array<string, string> full width signs, curly quotes, dashes, and Arabic and Persian digits as their ASCII ones */
    public static function ascii(): array
    {
        static $table = null;
        if ($table === null) {
            $table = [
                "\u{2018}" => "'", "\u{2019}" => "'", "\u{2BC}" => "'", "\u{2032}" => "'", "\u{201C}" => '"', "\u{201D}" => '"',
                "\u{2013}" => '-', "\u{2014}" => '-', "\u{3000}" => ' ', "\u{A0}" => ' ',
            ];
            for ($sign = 0x21; $sign <= 0x7E; $sign++) {
                $table["\xEF" . ($sign < 0x60 ? "\xBC" . chr($sign + 0x60) : "\xBD" . chr($sign + 0x20))] = strtolower(chr($sign));
            }
            for ($digit = 0; $digit <= 9; $digit++) {
                $table["\xD9" . chr(0xA0 + $digit)] = $table["\xDB" . chr(0xB0 + $digit)] = (string) $digit;
            }
        }
        return $table;
    }

    /** @return list<array<string, string>> the changes, each made or not */
    public static function changes(): array
    {
        static $changes = null;
        return $changes ??= [
            self::ascii(),
            self::unmarked(),
            ["\u{622}" => "\u{627}", "\u{623}" => "\u{627}", "\u{625}" => "\u{627}", "\u{671}" => "\u{627}"],
            ["\u{649}" => "\u{64A}"],
            ["\u{629}" => "\u{647}"],
        ];
    }

    /** @return array<string, string> without accents, Arabic vowels, the line that stretches a word, and signs without a width */
    private static function unmarked(): array
    {
        $table = ["\u{640}" => '', "\u{670}" => '', "\u{FEFF}" => ''];
        foreach ([["\xCC", 0x80, 0xBF], ["\xCD", 0x80, 0xAF], ["\xD9", 0x8B, 0x9F], ["\xE2\x80", 0x8B, 0x8F]] as [$lead, $from, $to]) {
            for ($last = $from; $last <= $to; $last++) {
                $table[$lead . chr($last)] = '';
            }
        }
        foreach (self::ACCENTED as $bare => $letters) {
            foreach (preg_split('//u', $letters, -1, PREG_SPLIT_NO_EMPTY) ?: [] as $letter) {
                $table[$letter] = $bare;
            }
        }
        return $table;
    }
}
