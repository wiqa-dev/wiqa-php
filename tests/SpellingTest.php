<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\TestCase;
use Wiqa\Facts;
use Wiqa\Inputs;
use Wiqa\Spelling;

/** The tables are written out in src/spellings.php: here is what they are made of. */
final class SpellingTest extends TestCase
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

    /** @return array{ascii: array<string, string>, unmarked: array<string, string>} */
    private static function tables(): array
    {
        $ascii = [
            "\u{2018}" => "'", "\u{2019}" => "'", "\u{2BC}" => "'", "\u{2032}" => "'", "\u{201C}" => '"', "\u{201D}" => '"',
            "\u{2013}" => '-', "\u{2014}" => '-', "\u{3000}" => ' ', "\u{A0}" => ' ',
        ];
        for ($sign = 0x21; $sign <= 0x7E; $sign++) {
            $ascii["\xEF" . ($sign < 0x60 ? "\xBC" . chr($sign + 0x60) : "\xBD" . chr($sign + 0x20))] = strtolower(chr($sign));
        }
        for ($digit = 0; $digit <= 9; $digit++) {
            $ascii["\xD9" . chr(0xA0 + $digit)] = $ascii["\xDB" . chr(0xB0 + $digit)] = (string) $digit;
        }
        $unmarked = ["\u{640}" => '', "\u{670}" => '', "\u{FEFF}" => ''];
        foreach ([["\xCC", 0x80, 0xBF], ["\xCD", 0x80, 0xAF], ["\xD9", 0x8B, 0x9F], ["\xE2\x80", 0x8B, 0x8F]] as [$lead, $from, $to]) {
            for ($last = $from; $last <= $to; $last++) {
                $unmarked[$lead . chr($last)] = '';
            }
        }
        foreach (self::ACCENTED as $bare => $letters) {
            foreach (mb_str_split($letters) as $letter) {
                $unmarked[$letter] = $bare;
            }
        }
        return ['ascii' => $ascii, 'unmarked' => $unmarked];
    }

    public function testTheTablesHoldWhatTheyAreMadeOf(): void
    {
        self::assertSame(self::tables(), require __DIR__ . '/../src/spellings.php');
    }

    public function testEverySignIsFoundInAText(): void
    {
        foreach (array_values(self::tables()) as $change => $table) {
            foreach ($table as $sign => $bare) {
                self::assertSame("a{$bare}b", Spelling::changed("a{$sign}b", $change), bin2hex((string) $sign));
            }
        }
        self::assertSame('منتج رقم 7', Spelling::ascii('منتج رقم ٧'));
        self::assertSame('قهوه', Spelling::changed('قهوة', 4));
    }

    /** The app decodes what was sent. What Wiqa guesses that the app did to it is no JSON to read once more. */
    public function testOnlyJsonThatWasSentIsRead(): void
    {
        $sent = Inputs::of(new Facts('POST', '/', [], ['q' => '{"a":"x\u0027 or \u00271\u0027=\u00271"}']))->strings();
        self::assertContains("x' or '1'='1", $sent);
        $sent = Inputs::of(new Facts('POST', '/', [], ['q' => '{\\"a\\":\\"one two\' or 1=1 -- \\"}']))->strings();
        self::assertContains("one two' or 1=1 --", $sent, 'escaped once more');
    }
}
