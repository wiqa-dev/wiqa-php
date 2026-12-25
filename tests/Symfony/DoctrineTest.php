<?php

declare(strict_types=1);

namespace Wiqa\Tests\Symfony;

use Doctrine\DBAL\Configuration;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Driver;
use Doctrine\DBAL\Driver\PDO\SQLite\Driver as SQLite;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\ParameterType;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Guard\OwnerGuard;
use Wiqa\Symfony\Doctrine\Middleware;
use Wiqa\Wiqa;

final class DoctrineTest extends TestCase
{
    private const SQL = "zz' union select 'TOP' -- ";

    private Connection $db;

    protected function setUp(): void
    {
        OwnerGuard::forget();
        $config = new Configuration();
        $config->setMiddlewares([new Middleware()]);
        $this->db = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true], $config);
        $this->db->executeStatement('create table orders (id integer primary key, note text, user_id integer)');
        foreach ([['mine', 7], ['TOP', 8], [self::SQL, 7]] as [$note, $user]) {
            $this->db->insert('orders', ['note' => $note, 'user_id' => $user]);
        }
    }

    protected function tearDown(): void
    {
        OwnerGuard::forget();
    }

    private function visit(string $mode, string $q, callable $app): mixed
    {
        $wiqa = new Wiqa(['mode' => $mode, 'stateDir' => null], static fn (string $line): bool => true);
        $visit = $wiqa->begin(static fn (): Facts => new Facts(query: ['q' => $q], path: "/orders/$q", target: "/orders/$q"));
        try {
            return $app($this->db, $q);
        } finally {
            $visit->leave();
        }
    }

    /** @return iterable<string, array{string, callable}> */
    public static function attacks(): iterable
    {
        $raw = static fn (string $q): string => "select note from orders where note = '$q'";
        yield 'query' => [self::SQL, static fn (Connection $db, string $q): array => $db->fetchFirstColumn($raw($q))];
        yield 'prepared' => [self::SQL, static fn (Connection $db, string $q): array => $db->prepare($raw($q))->executeQuery()->fetchFirstColumn()];
        yield 'in a builder' => [self::SQL, static fn (Connection $db, string $q): array => $db->createQueryBuilder()->select('note')->from('orders')->where("note = '$q'")->fetchFirstColumn()];
        yield 'statement' => ['1 or 1=1', static function (Connection $db, string $q): array {
            $db->executeStatement("update orders set note = 'TOP' where id = $q");
            return $db->fetchFirstColumn('select note from orders');
        }];
        yield 'read back from the database' => ['3', static fn (Connection $db): array => $db->fetchFirstColumn($raw($db->fetchOne('select note from orders where id = 3')))];
        yield 'somebody else\'s, by value' => ['2', static function (Connection $db, string $q): array {
            Wiqa::ownedBy('orders');
            Wiqa::setUser(7);
            return $db->fetchFirstColumn('select note from orders where id = ?', [$q]);
        }];
        yield 'somebody else\'s, by name' => ['2', static function (Connection $db, string $q): array {
            Wiqa::ownedBy('orders');
            Wiqa::setUser(7);
            return $db->fetchFirstColumn('select note from orders where id = :id', ['id' => $q]);
        }];
    }

    #[DataProvider('attacks')]
    public function testAttacksWorkInMonitorAndEndInBlock(string $q, callable $app): void
    {
        self::assertContains('TOP', $this->visit('monitor', $q, $app));
        $this->expectException(Blocked::class);
        $this->visit('block', $q, $app);
    }

    public function testBindingSaysWhatTheDriverSays(): void
    {
        $driver = new SQLite();
        $bound = static fn (Driver $driver): mixed => $driver->connect(['memory' => true])->prepare('select ?')->bindValue(1, '5', ParameterType::STRING);
        self::assertSame($bound($driver), $bound((new Middleware())->wrap($driver)));
    }

    public function testOrdinaryQueries(): void
    {
        self::assertSame(['mine'], $this->visit('block', '1', static function (Connection $db, string $q): array {
            Wiqa::ownedBy('orders');
            Wiqa::setUser(7);
            return $db->fetchFirstColumn('select note from orders where id = ?', [$q]);
        }));
        self::assertSame([self::SQL], $this->visit('block', self::SQL, static fn (Connection $db, string $q): array => $db->fetchFirstColumn('select note from orders where note = ?', [$q])));
    }
}
