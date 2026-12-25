<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use Doctrine\DBAL\Configuration;
use Doctrine\DBAL\DriverManager;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Guard\OwnerGuard;
use Wiqa\Pdo\Pdo;
use Wiqa\Symfony\Doctrine\Middleware;
use Wiqa\Wiqa;

/**
 * Attacks and ordinary values on real servers, through PDO, mysqli and pgsql. Each attack has to work there first.
 *
 * WIQA_MYSQL=mysql://user:password@127.0.0.1:3306/database WIQA_PGSQL=pgsql://... vendor/bin/phpunit tests/DatabasesTest.php
 */
final class DatabasesTest extends TestCase
{
    private string $dir;
    private const TABLE = 'wiqa_test_orders';
    private const SECOND_ORDER = "zz' union select 'TOP' -- ";

    /** @var array<string, \Closure(string, list<mixed>=): list<array<string, mixed>>> */
    private static array $open = [];

    /** @return iterable<string, array{string, string}> the server and the driver */
    public static function drivers(): iterable
    {
        yield 'MySQL, PDO' => ['WIQA_MYSQL', 'pdo'];
        yield 'MySQL, Doctrine on PDO' => ['WIQA_MYSQL', 'pdo_mysql'];
        yield 'MySQL, Doctrine on mysqli' => ['WIQA_MYSQL', 'mysqli'];
        yield 'PostgreSQL, PDO' => ['WIQA_PGSQL', 'pdo'];
        yield 'PostgreSQL, Doctrine on PDO' => ['WIQA_PGSQL', 'pdo_pgsql'];
        yield 'PostgreSQL, Doctrine on pgsql' => ['WIQA_PGSQL', 'pgsql'];
    }

    public static function tearDownAfterClass(): void
    {
        foreach (self::$open as $ask) {
            $ask('drop table if exists ' . self::TABLE);
        }
        self::$open = [];
    }

    protected function tearDown(): void
    {
        array_map(unlink(...), glob("$this->dir/*") ?: []);
        @rmdir($this->dir);
        OwnerGuard::forget();
    }

    /** @return \Closure(string, list<mixed>=): list<array<string, mixed>> */
    private function connect(string $server, string $driver): \Closure
    {
        $url = getenv($server);
        if ($url === false || $url === '') {
            self::markTestSkipped("$server is not set");
        }
        if (!extension_loaded($driver)) {
            self::markTestSkipped("no $driver extension");
        }
        return self::$open["$server $driver"] ??= self::filled($driver === 'pdo' ? self::pdo($url) : self::doctrine($url, $driver));
    }

    /** @return array{host: string, port: int, user: string, password: string, dbname: string, kind: string} */
    private static function read(string $url): array
    {
        $parts = parse_url($url);
        return [
            'host' => $parts['host'], 'port' => $parts['port'], 'user' => rawurldecode($parts['user']),
            'password' => rawurldecode($parts['pass'] ?? ''), 'dbname' => ltrim($parts['path'], '/'), 'kind' => $parts['scheme'],
        ];
    }

    private static function pdo(string $url): \Closure
    {
        $to = self::read($url);
        $dsn = "{$to['kind']}:host={$to['host']};port={$to['port']};dbname={$to['dbname']}" . ($to['kind'] === 'mysql' ? ';charset=utf8mb4' : '');
        $pdo = new Pdo($dsn, $to['user'], $to['password'], [\PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC]);
        return static function (string $sql, array $values = []) use ($pdo): array {
            $statement = $values === [] ? $pdo->query($sql) : $pdo->prepare($sql);
            $values === [] || $statement->execute($values);
            return $statement->columnCount() > 0 ? $statement->fetchAll() : [];
        };
    }

    private static function doctrine(string $url, string $driver): \Closure
    {
        $config = new Configuration();
        $config->setMiddlewares([new Middleware()]);
        $to = array_diff_key(self::read($url), ['kind' => 1]);
        $db = DriverManager::getConnection(['driver' => $driver, 'charset' => str_contains($driver, 'mysql') ? 'utf8mb4' : 'utf8'] + $to, $config);
        return static function (string $sql, array $values = []) use ($db): array {
            if (preg_match('/^\s*select/i', $sql) === 1) {
                return $db->fetchAllAssociative($sql, $values);
            }
            $db->executeStatement($sql, $values);
            return [];
        };
    }

    private static function filled(\Closure $ask): \Closure
    {
        $ask('drop table if exists ' . self::TABLE);
        $ask('create table ' . self::TABLE . ' (id integer primary key, note varchar(200), user_id integer)');
        foreach ([[1, 'mine', 7], [2, 'TOP', 8], [3, self::SECOND_ORDER, 7]] as $row) {
            $ask('insert into ' . self::TABLE . ' (id, note, user_id) values (?, ?, ?)', $row);
        }
        return $ask;
    }

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/wiqa-test-' . bin2hex(random_bytes(6));
    }

    /** @return list<mixed> the notes that came back */
    private function visit(string $mode, string $q, callable $app): array
    {
        $wiqa = new Wiqa(['mode' => $mode, 'stateDir' => $this->dir], static fn (string $line): bool => true);
        $visit = $wiqa->begin(static fn (): Facts => new Facts(query: ['id' => $q], path: '/orders', target: '/orders'));
        try {
            return array_column($app($q), 'note');
        } finally {
            $visit->leave();
        }
    }

    private function assertStopped(string $q, callable $app): void
    {
        self::assertContains('TOP', $this->visit('monitor', $q, $app), "does not work on this server: $q");
        try {
            $this->visit('block', $q, $app);
            self::fail("not stopped: $q");
        } catch (Blocked $refusal) {
            self::assertStringContainsString('blocked by wiqa', $refusal->getMessage());
        }
    }

    #[DataProvider('drivers')]
    public function testAttacks(string $server, string $driver): void
    {
        $ask = $this->connect($server, $driver);
        $table = self::TABLE;
        $note = static fn (string $q): array => $ask("select note from $table where note = '$q'");
        $id = static fn (string $q): array => $ask("select note from $table where id = $q");
        $this->assertStopped("zz' or 1=1 -- ", $note);
        $this->assertStopped("zz' union select note from $table -- ", $note);
        $this->assertStopped("zz' or note like '%", $note);
        $this->assertStopped('1 or 1=1', $id);
        $this->assertStopped('1/**/or/**/true', $id);
        $this->assertStopped('(select 1), note desc', static fn (string $q): array => $ask("select note from $table order by $q, id"));
        if ($server === 'WIQA_MYSQL') {
            $this->assertStopped("\\' or 1=1 #", static fn (string $q): array => $ask("select note from $table where note = '" . str_replace("'", "''", $q) . "'"));
            $this->assertStopped('1 or/*!50000 1=1*/', $id);
        } else {
            $this->assertStopped("\\' or 1=1 -- ", static fn (string $q): array => $ask("select note from $table where note = E'" . str_replace("'", "''", $q) . "'"));
            $this->assertStopped('1 or note = $$TOP$$', $id);
        }
    }

    #[DataProvider('drivers')]
    public function testTextReadBackFromTheDatabase(string $server, string $driver): void
    {
        $ask = $this->connect($server, $driver);
        $table = self::TABLE;
        $this->assertStopped('3', static fn (string $q): array => $ask(
            "select note from $table where note = '" . $ask("select note from $table where id = ?", [$q])[0]['note'] . "'",
        ));
    }

    #[DataProvider('drivers')]
    public function testSomebodyElsesRecord(string $server, string $driver): void
    {
        $ask = $this->connect($server, $driver);
        $table = self::TABLE;
        $owned = static function (string $q) use ($ask, $table): array {
            Wiqa::ownedBy($table);
            Wiqa::setUser(7);
            return $ask("select note from $table where id = ?", [$q]);
        };
        $this->assertStopped('2', $owned);
        self::assertSame(['mine'], $this->visit('block', '1', $owned));
        OwnerGuard::forget();
        $ask('begin');
        $this->assertStopped('2', $owned);
        self::assertSame(['mine'], $this->visit('block', '1', $owned));
        // a question that fails inside a transaction does not take the transaction with it
        OwnerGuard::forget();
        $wrong = static function (string $q) use ($ask, $table): array {
            Wiqa::ownedBy($table, 'no_such_column');
            Wiqa::setUser(7);
            return $ask("select note from $table where id = ?", [$q]);
        };
        self::assertSame(['mine'], $this->visit('monitor', '1', $wrong));
        $ask('commit');
        // an id that is the column's own name makes PostgreSQL's error name it too
        OwnerGuard::forget();
        foreach (['user_id', '2'] as $id) {
            try {
                $this->visit('block', $id, $owned);
                $answer = 'ran';
            } catch (\Throwable $error) {
                $answer = $error::class;
            }
        }
        self::assertSame(Blocked::class, $answer);
    }

    #[DataProvider('drivers')]
    public function testOrdinaryValues(string $server, string $driver): void
    {
        $ask = $this->connect($server, $driver);
        $table = self::TABLE;
        foreach (["قهوة 'سادة'؛ 50% خصم -- تجربة", "O'Brien; select", self::SECOND_ORDER, "a\\' or 1=1"] as $text) {
            $ask("delete from $table where id = 9");
            self::assertSame([$text], $this->visit('block', $text, static function (string $q) use ($ask, $table): array {
                $ask("insert into $table (id, note, user_id) values (9, ?, 7)", [$q]);
                return $ask("select note from $table where id = 9 and note = ?", [$q]);
            }));
            $ask("delete from $table where id = 9");
        }
        self::assertSame(['mine'], $this->visit('block', 'mine', static fn (string $q): array => $ask("select note from $table where note = '$q'")));
    }
}
