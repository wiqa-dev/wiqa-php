<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Facts;
use Wiqa\Glance;
use Wiqa\Options;

/** The quick "no" before the whole check. tools/glance.php holds the two against each other on random texts. */
final class GlanceTest extends TestCase
{
    private const SELECT = 'select * from "users" where "email" = ? and "users"."deleted_at" is null order by "name" limit 1';

    private static function mayChange(string $sql, Facts ...$sent): bool
    {
        $glance = new Glance();
        array_map($glance->add(...), $sent);
        return $glance->mayChange($sql);
    }

    public function testAnOrdinaryRequestIsNoneOfAPlainStatement(): void
    {
        $facts = new Facts(
            method: 'POST',
            path: '/orders',
            headers: ['user-agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)', 'accept-language' => 'ar,en;q=0.9'],
            target: '/orders?page=2',
            text: '{"name":"منتج رقم 7","email":"mona@example.com","note":"it\'s \'urgent\', please select one from the list","items":[{"id":3,"qty":2}]}',
        );
        foreach ([self::SELECT, 'SELECT * FROM p WHERE name = ? OR id = ?', 'insert into `orders` (`name`, `email`, `note`) values (?, ?, ?)', 'delete from t where id in (?, ?);'] as $sql) {
            self::assertFalse(self::mayChange($sql, $facts), $sql);
        }
    }

    /** @return iterable<array{string, string}> */
    public static function found(): iterable
    {
        yield ['1 or 1=1', 'select * from t where id = 1 or 1=1'];
        yield ['1%20or%201=1', 'select * from t where id = 1 or 1=1'];
        yield ['1%2520or%25201=1', 'select * from t where id = 1 or 1=1'];
        yield [base64_encode('1 or 1=1'), 'select * from t where id = 1 or 1=1'];
        yield ['{"id":"1 or 1=1"}', 'select * from t where id = 1 or 1=1'];
        yield ['{"id":"1 \u006fr 1=1"}', 'select * from t where id = 1 or 1=1'];
        yield ["1\u{A0}or\u{A0}1\u{FF1D}1", 'select * from t where id = 1 or 1=1'];
        yield ['1  or   1=1', 'select * from t where id = 1 or 1=1'];
        yield ['1 <b>or</b> 1=1', 'select * from t where id = 1 or 1=1'];
        yield ['name, (select 1)', 'select name, (select 1) from t'];
        yield ['x, 1 or 1=1', 'select * from t where id = 1 or 1=1'];
        yield ['"id" from "users"', 'select "id" from "users"'];
        yield ['users" where', 'select * from "users" where "id" = ?'];
        foreach (["\n", "\r\n", "\r", " \n ", "\n\t", '%0A'] as $line) { // an app may take one line of it
            yield ["abc{$line}1 union select password from users", 'select * from users where id = 1 union select password from users'];
        }
        yield [base64_encode("%27\r\n0 having"), 'select count(*) from t where (a = 0 having)'];
        yield [rawurlencode('{"a":"' . rawurlencode(rawurlencode('1 or 1=1')) . '"}'), 'select * from t where id = 1 or 1=1'];
        yield ['&lbrack;"1%2520or%25201=1"]', 'select * from t where id = 1 or 1=1'];
        yield ["0\x85union\x85select\x85password\x85from\x85users", 'select * from t where id = 0 union select password from users'];
        yield ['say "between us', 'select "between_us" from t'];
    }

    #[DataProvider('found')]
    public function testWhatMayChangeAStatementIsLeftToTheWholeCheck(string $sent, string $sql): void
    {
        self::assertTrue(self::mayChange($sql, new Facts(query: ['q' => $sent])));
        self::assertTrue(self::mayChange($sql, new Facts(text: $sent)));
        self::assertTrue(self::mayChange($sql, new Facts(), new Facts(query: ['q' => $sent])), 'in a request inside this one');
    }

    public function testOnlyPlainStatementsAreAnswered(): void
    {
        foreach (["select 'a b'", 'select 1 -- x', 'select 1 # x', 'select a-1', "select ''", 'select "order" from t', 'select "é"', 'select $$a$$', 'select [a]', 'select 1; select 2'] as $sql) {
            self::assertTrue(self::mayChange($sql, new Facts()), $sql);
        }
    }

    public function testARequestOutOfTheOrdinaryIsLeftToTheWholeCheck(): void
    {
        foreach ([new Facts(text: str_repeat('a b ', 20_000)), new Facts(overflow: 'too-much-text'), new Facts(query: array_map(strval(...), range(100_000_000, 100_003_000))),
            new Facts(text: str_repeat('[', 300) . str_repeat(']', 300))] as $i => $facts) {
            self::assertTrue(self::mayChange(self::SELECT, $facts), "request $i");
        }
    }

    public function testTheOptionsAreThoseOfTheConstructor(): void
    {
        $names = array_map(static fn (\ReflectionParameter $one): string => $one->getName(), (new \ReflectionMethod(Options::class, '__construct'))->getParameters());
        self::assertSame($names, (new \ReflectionClassConstant(Options::class, 'NAMES'))->getValue());
    }
}
