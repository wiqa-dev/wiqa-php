<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Facts;
use Wiqa\Inputs;
use Wiqa\SentFile;

final class InputsTest extends TestCase
{
    /** @return iterable<string, array{Facts, string}> */
    public static function sent(): iterable
    {
        $attack = "x' or 1=1";
        yield 'query' => [new Facts(query: ['q' => $attack]), $attack];
        yield 'a name' => [new Facts(query: [$attack => '1']), $attack];
        yield 'deep in a body' => [new Facts(body: ['a' => [['b' => $attack]]]), $attack];
        yield 'an object' => [new Facts(body: (object) ['a' => (object) ['b' => $attack]]), $attack];
        yield 'a number' => [new Facts(body: ['a' => -5]), '-5'];
        yield 'body as text' => [new Facts(body: $attack), $attack];
        yield 'JSON body as text' => [new Facts(body: json_encode(['a' => $attack])), $attack];
        yield 'path' => [new Facts(path: '/a/' . rawurlencode($attack)), $attack];
        yield 'cookie' => [new Facts(cookies: ['c' => $attack]), $attack];
        yield 'browser' => [new Facts(headers: ['user-agent' => $attack]), $attack];
        yield 'own header' => [new Facts(headers: ['x-tenant' => $attack]), $attack];
        yield 'JSON in a value' => [new Facts(query: ['f' => '{"name":' . json_encode($attack) . '}']), $attack];
        yield 'base64' => [new Facts(query: ['f' => base64_encode($attack)]), $attack];
        yield 'base64 for addresses' => [new Facts(query: ['f' => rtrim(strtr(base64_encode("???>>>$attack"), '+/', '-_'), '=')]), "???>>>$attack"];
        yield 'JSON in base64' => [new Facts(query: ['f' => base64_encode(json_encode(['id' => $attack]))]), $attack];
        yield 'encoded twice' => [new Facts(query: ['f' => rawurlencode($attack)]), $attack];
        yield 'HTML entities' => [new Facts(query: ['f' => 'x&#39; or 1=1']), $attack];
        yield 'backslashes' => [new Facts(query: ['f' => "x\\' or 1\\=1"]), $attack];
        yield 'tags' => [new Facts(query: ['f' => "x' <b>or</b> 1=1"]), $attack];
        yield 'tags where spaces were' => [new Facts(query: ['f' => "x'<b>or</b>1=1"]), "x' or 1=1"];
        yield 'many spaces' => [new Facts(query: ['f' => "x'  or \t 1=1"]), $attack];
        yield 'many more spaces' => [new Facts(query: ['f' => "x'" . str_repeat(' ', 70_000) . 'or 1=1']), $attack];
        yield 'no spaces' => [new Facts(query: ['f' => $attack]), "x'or1=1"];
        yield 'made a name' => [new Facts(query: ['f' => $attack]), "x'_or_1=1"];
        yield 'a line' => [new Facts(query: ['f' => "a\r\n$attack\nb"]), $attack];
        yield 'a parameter' => [new Facts(query: ['f' => "a&$attack&b"]), $attack];
        yield 'blanks' => [new Facts(query: ['f' => " \u{200B}\0\u{A0}$attack\u{3000} \u{FEFF}"]), $attack];
        yield 'capital letters' => [new Facts(query: ['f' => "É' OR 1=1"]), "é' or 1=1"];
        yield 'uploaded file' => [new Facts(files: [new SentFile('f', "$attack.png", 'image/png', null)]), "$attack.png"];
        yield 'proxy' => [new Facts(headers: ['x-forwarded-for' => $attack]), $attack];
        yield 'the rest of a path' => [new Facts(path: "/page/'/**/or/**/1=1"), "'/**/or/**/1=1"];
        yield 'address as sent' => [new Facts(target: "/a?q='%20or'"), "/a?q='%20or'"];
        yield 'escaped for LIKE' => [new Facts(query: ['q' => "' or 1=1 -- _"]), "' or 1=1 -- \\_"];
        yield 'a word' => [new Facts(query: ['q' => "zz x'/**/or/**/1=1"]), "x'/**/or/**/1=1"];
        yield 'an item' => [new Facts(query: ['q' => "zz, a') or ('1'='1 "]), "a') or ('1'='1"];
        yield 'an item of words' => [new Facts(query: ['q' => '9,0 or 1']), '0 or 1'];
        yield 'an item in base64' => [new Facts(query: ['q' => base64_encode('9|0 or 1')]), '0 or 1'];
        yield 'base64 seen as a word before' => [new Facts(query: ['a' => 'zz ' . base64_encode("$attack--"), 'q' => base64_encode("$attack--")]), "$attack--"];
        yield 'encoded and seen as a word before' => [new Facts(query: ['a' => 'zz %27or%271%27=%271', 'q' => '%27or%271%27=%271']), "'or'1'='1"];
        yield 'JSON seen as a word before' => [new Facts(query: ['a' => 'zz {"n":"x\\u0027or/**/1=1"}', 'q' => '{"n":"x\\u0027or/**/1=1"}']), "x'or/**/1=1"];
        yield 'a word of a long text' => [new Facts(query: ['q' => str_repeat('zz ', 30_000) . "x'/**/or/**/1=1"]), "x'/**/or/**/1=1"];
        yield 'not UTF-8' => [new Facts(query: ['f' => "\xFF$attack"]), "\xFF$attack"];
    }

    #[DataProvider('sent')]
    public function testEveryPlaceAndFormIsRead(Facts $facts, string $expected): void
    {
        self::assertContains($expected, Inputs::of($facts)->strings());
    }

    public function testWordsAloneTakeNoRoom(): void
    {
        self::assertSame([], Inputs::of(new Facts(query: ['a' => 'tea 2', 'b' => 5, 'c' => true], path: 'x'))->strings());
    }

    public function testOrdinaryWordsAreNotJudgedOneByOne(): void
    {
        $text = 'confirm (your name) on 2024-01-01, use count(*), set "John Smith" or (\'active\') and/or (part 10)';
        self::assertSame([], array_values(array_filter(Inputs::of(new Facts(query: ['q' => $text]))->strings(), static fn (string $kept): bool
            => preg_match('/^(\(your|name\)|2024-01-01,?|count\(\*\),?|10\)|\(\'active\'\)|"John)$/', $kept) === 1 && $kept !== '"John')));
    }

    public function testARequestThatCannotBeReadWholeSaysSo(): void
    {
        self::assertSame('', Inputs::of(new Facts(body: ['a' => str_repeat('a', 1_000_000)]))->overflow());
        self::assertSame('too-much-text', Inputs::of(new Facts(body: [str_repeat('a;', 4_500_000), str_repeat('b;', 4_500_000)]))->overflow());
        $deep = 'x';
        for ($i = 0; $i < 300; $i++) {
            $deep = [$deep];
        }
        self::assertSame('too-deep', Inputs::of(new Facts(body: $deep))->overflow());
        self::assertSame('too-deep', Inputs::of(new Facts(body: json_encode($deep)))->overflow());
    }

    public function testLongTextOfOneSignIsReadFast(): void
    {
        $start = hrtime(true);
        foreach (["\u{200B}", ' x', '%', '&', '\\', '<', '[', '{', "\u{A0}x", '=', 'é', '%25', '&amp;'] as $sign) {
            Inputs::of(new Facts(query: ['q' => 'a' . str_repeat($sign, intdiv(200_000, strlen($sign))) . 'b', 'r' => str_repeat($sign, 50_000)]));
        }
        self::assertLessThan(5, (hrtime(true) - $start) / 1e9);
    }
}
