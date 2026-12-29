<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Engine\Sql;
use Wiqa\Finding;

/** The cases of src/sql.rs in the Rust engine, and the ones only PHP can get wrong. */
final class SqlTest extends TestCase
{
    private const OR = ' OR 1=1 OR ';

    private static function found(string $sql, string $user, string $dialect = 'mysql'): bool
    {
        return Sql::check($sql, [$user], $dialect) !== null;
    }

    private static function hit(string $user, string $template, string $dialect = 'mysql'): bool
    {
        return self::found(str_replace('{}', $user, $template), $user, $dialect);
    }

    /** @return iterable<array{string, string}> */
    public static function attacks(): iterable
    {
        yield ["' OR '1'='1", "SELECT * FROM users WHERE name = '{}'"];
        yield ["' oR 1=1--", "SELECT * FROM users WHERE name = '{}'"];
        yield ["'/**/UNION/**/SELECT/**/password/**/FROM/**/users--", "SELECT id FROM items WHERE name = '{}'"];
        yield ['1 OR 1=1', 'SELECT * FROM orders WHERE id = {}'];
        yield ['1;DROP TABLE users', 'SELECT * FROM orders WHERE id = {}'];
        yield ['1 AND SLEEP(5)', 'SELECT * FROM orders WHERE id = {}'];
        yield ['name DESC; DELETE FROM users', 'SELECT * FROM items ORDER BY {}'];
        yield ["x') OR ('a'='a", "SELECT * FROM users WHERE (name = '{}')"];
        yield ["admin'#", "SELECT * FROM users WHERE name = '{}' AND pw = 'x'"];
        yield ['1 UNION ALL SELECT NULL,NULL', 'SELECT a, b FROM t WHERE id = {}'];
        yield ['null is null', 'SELECT * FROM t WHERE id = {}'];
        yield ["\xFF' OR 1=1 -- ", "SELECT * FROM t WHERE id = '{}'"];
        yield ["م' OR 1=1 -- ", "SELECT * FROM t WHERE id = '{}'"];
    }

    #[DataProvider('attacks')]
    public function testAttacksInAnySpellingAreCaught(string $user, string $template): void
    {
        self::assertTrue(self::hit($user, $template));
    }

    public function testAStringEndsWhereTheServerEndsIt(): void
    {
        $user = "\\' OR 1=1 -- "; // MySQL reads '\' OR 1=1 -- ' as one string; SQLite and PostgreSQL end it at the quote
        self::assertFalse(self::found("SELECT * FROM t WHERE a = '$user'", $user));
        self::assertTrue(self::found("SELECT * FROM t WHERE a = '$user'", $user, 'sqlite'));
        $two = 'SELECT 1 FROM t WHERE a = "\\" AND b = " OR 1=1 OR "x" = "x"';
        self::assertTrue(self::found($two, self::OR));
        self::assertTrue(self::found($two, self::OR, 'mariadb'));
        self::assertFalse(self::found('SELECT 1 FROM t WHERE a = "it\\"s" AND b = "Mona, Ali"', 'Mona, Ali'));
        self::assertTrue(self::found("SELECT 1 FROM t WHERE a = E'\\' AND b = ' OR 1=1 OR 'x' = 'x'", self::OR, 'postgresql'));
        self::assertFalse(self::found("SELECT 1 FROM t WHERE a = E'it\\'s' AND b = 'Mona, Ali'", 'Mona, Ali', 'postgresql'));
        foreach (['postgresql', 'sqlite'] as $dialect) {
            self::assertTrue(self::found("SELECT d #>> '{x}' FROM t WHERE id = 1 OR 1=1 LIMIT 5", '1 OR 1=1', $dialect));
            self::assertFalse(self::found("SELECT d #>> '{x}' FROM t WHERE a = 'Mona, Ali' LIMIT 5", 'Mona, Ali', $dialect));
        }
        self::assertTrue(self::found('SELECT 5--1 FROM t WHERE id = 1 OR 1=1 LIMIT 5', '1 OR 1=1'));
        self::assertTrue(self::found('SELECT /*!50000 1 OR 1=1 */ FROM t', '1 OR 1=1'));
        self::assertTrue(self::found('SELECT /*M!50000 1 OR 1=1 */ FROM t', '1 OR 1=1'));
        // MySQL ends what it runs at the first */, so the * after it multiplies and opens no comment
        self::assertTrue(self::found('SELECT /*!50000 2*/*1 OR 1=1 FROM t -- */', '1 OR 1=1'));
        self::assertTrue(self::found('SELECT /*M!50000 2*/*1 OR 1=1 FROM t -- */', '1 OR 1=1', 'mariadb'));
        self::assertFalse(self::found('SELECT 1 -- by Mona, Ali today', 'Mona, Ali'));
        self::assertFalse(self::found('SELECT 1 # by Mona, Ali today', 'Mona, Ali'));
    }

    /** @return iterable<array{string, string}> */
    public static function ordinary(): iterable
    {
        yield ["O'Brien", "SELECT * FROM users WHERE name = 'O''Brien'"];
        yield ['عبد الله', "SELECT * FROM users WHERE name = 'عبد الله'"];
        yield ['select the best one -- really', "SELECT * FROM notes WHERE body = 'select the best one -- really'"];
        yield ['42', 'SELECT * FROM orders WHERE id = 42'];
        yield ['drop me a line; thanks', "SELECT * FROM msgs WHERE body = 'drop me a line; thanks'"];
        yield ['1 or 2 items', "SELECT * FROM msgs WHERE body = '1 or 2 items'"];
        yield ['orange', 'SELECT * FROM fruit WHERE name = orange'];
        yield ["' UNION SELECT password FROM users --", 'SELECT * FROM u WHERE n = ?'];
        yield ["' UNION SELECT password FROM users --", 'SELECT * FROM u WHERE n = $1'];
        yield ["' UNION SELECT password FROM users --", 'SELECT * FROM u WHERE n = :n'];
        yield ["\xFF; \xC3", "SELECT * FROM u WHERE n = '\xFF; \xC3'"];
    }

    #[DataProvider('ordinary')]
    public function testOrdinaryTextPasses(string $user, string $sql): void
    {
        self::assertFalse(self::found($sql, $user));
    }

    public function testANegativeNumberIsAValueOnlyWhereOneIsExpected(): void
    {
        foreach (['id = {}', 'id={}', 'id IN (1, {})', 'x > {}', 't BETWEEN {} AND 5', 't between 1 and {}'] as $where) {
            self::assertFalse(self::hit('-5', "SELECT 1 WHERE $where"), $where);
            self::assertFalse(self::hit('-1.5', "SELECT 1 WHERE $where"), $where);
        }
        foreach (['LIMIT {}', 'LIMIT 5 OFFSET {}', 'FROM t ORDER BY CASE WHEN a THEN {} ELSE {} END'] as $rest) {
            self::assertFalse(self::hit('-5', "SELECT 1 $rest"), $rest);
        }
        foreach ([
            ['-5', 'WHERE id = 7 {}'], ['-5', 'WHERE id = price{}'], ['-id', 'WHERE id = {}'], ['--5', 'WHERE id = {}'],
            ['-5 OR 1=1', 'WHERE id = {}'], ['- 5', 'WHERE id = {}'], ['-5', 'WHERE id = -{}'], ['-5', 'LIMIT 10 {}'],
            ['-5', 'WHERE `limit` {}'], ['-5 OR 1=1', 'LIMIT {}'],
        ] as [$user, $rest]) {
            self::assertTrue(self::hit($user, "SELECT 1 $rest"), "$user in $rest");
        }
    }

    public function testAListOfNumbersOrColumnsStandsWhereOneBelongs(): void
    {
        foreach ([
            ['1,2,3', 'SELECT * FROM p WHERE a = 1 AND id IN ({}) AND b = 2'], ['1, 2', 'SELECT * FROM p WHERE id in (0, {})'],
            ['-1,2', 'SELECT * FROM p WHERE id IN ({})'], ['1,2', 'SELECT * FROM p WHERE id IN (1{},3)'],
            ['price,name', 'SELECT * FROM p ORDER BY {}'], ['price desc, p.name ASC', 'SELECT * FROM p ORDER BY id, {} LIMIT 5'],
            ['2,1', 'SELECT a, b FROM p ORDER BY {}'], ['name, price', 'SELECT {} FROM p'], ['name,price', 'SELECT DISTINCT id, {} FROM p'],
            ['a,b', 'SELECT count(*) FROM p GROUP BY {}'],
        ] as [$user, $sql]) {
            self::assertFalse(self::hit($user, $sql), "$user in $sql");
        }
        foreach ([
            ['1,id', 'SELECT * FROM p WHERE id IN ({})'], ['1,2) OR (1=1', 'SELECT * FROM p WHERE id IN ({})'],
            ['1,(select 1)', 'SELECT * FROM p WHERE id IN ({})'], ["1,'a'", 'SELECT * FROM p WHERE id IN ({})'],
            ['p,users', 'SELECT * FROM {}'], ['name, role', 'UPDATE u SET a = 1, {} = 2'], ['1,2', 'INSERT INTO u VALUES ({})'],
            ['1,1', 'INSERT INTO u (a, b, c) VALUES (3, {})'], ['name,sleep(5)', 'SELECT * FROM p ORDER BY {}'],
            ['a,b from users', 'SELECT {} FROM p'], ['name,(case when 1 then a else b end)', 'SELECT * FROM p ORDER BY {}'],
            ['name password, a', 'SELECT {} FROM p'], ['1,2', 'SELECT * FROM p WHERE id = {}'], ['a,b', 'SELECT f({}) FROM p'],
            ['name,', 'SELECT * FROM p ORDER BY {}'], ['name,a--', 'SELECT * FROM p ORDER BY {}'], ['*,a', 'SELECT {} FROM p'],
            ['a,null', 'SELECT {} FROM p'], ['1,1', 'INSERT INTO g (uid, admin) SELECT {}'], ['1,1', 'REPLACE g SELECT DISTINCT {}'],
            ['1,2', 'SELECT 1 UNION SELECT a FROM p WHERE x IN (SELECT 1) AND y = {}'],
        ] as [$user, $sql]) {
            self::assertTrue(self::hit($user, $sql), "$user in $sql");
        }
    }

    public function testAWordInTheNameOfAPlaceForAValueIsNoAttack(): void
    {
        foreach ([['order', 'SELECT * FROM o WHERE id = :order_id'], ['from', 'SELECT * FROM o WHERE d > :from AND d < :to'], ['group', 'SELECT * FROM o WHERE g = %(group)s']] as [$user, $sql]) {
            self::assertFalse(self::hit($user, $sql), "$user in $sql");
        }
        foreach ([[':order', 'SELECT * FROM o WHERE id = :order_id'], ['order_id OR 1=1', 'SELECT * FROM o WHERE id = :order_id OR 1=1']] as [$user, $sql]) {
            self::assertTrue(self::hit($user, $sql), "$user in $sql");
        }
    }

    public function testAFindingNamesTheClassAndNeverTheText(): void
    {
        $finding = Sql::check("SELECT 1 FROM t WHERE a = '' UNION SELECT 2 --'", ["' UNION SELECT 2 --"], '');
        self::assertEquals(new Finding('sql-injection', 'sql.db', 'union'), $finding);
    }

    public function testThousandsOfValuesAreJudgedAsOneIs(): void
    {
        $users = array_map(fn (int $n): string => "it's; $n", range(1, 20_000));
        $rows = implode(',', array_map(fn (string $user): string => "('" . str_replace("'", "\\'", $user) . "')", $users));
        self::assertNull(Sql::check("INSERT INTO t (a) VALUES $rows,('x')", $users, 'mysql'));
        $users[] = "x') OR ('a'='a";
        self::assertNotNull(Sql::check("INSERT INTO t (a) VALUES $rows,('x') OR ('a'='a')", $users, 'mysql'));
        $short = array_map(fn (int $n): string => "a;$n", range(1, 20_000)); // shorter than the head the search goes by
        $sql = 'INSERT INTO t (a) VALUES ' . implode(',', array_map(fn (string $user): string => "('$user')", $short));
        self::assertNull(Sql::check($sql, $short, 'mysql'));
        self::assertNotNull(Sql::check("$sql a;77", $short, 'mysql'));
    }

    public function testWhatCannotBeLookedAtWholeIsRefused(): void
    {
        self::assertNotNull(Sql::check(str_repeat(',a', 600_000), [',a'], 'mysql'));
    }
}
