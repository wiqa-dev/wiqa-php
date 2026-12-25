<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Guard\OwnerGuard;
use Wiqa\Pdo\Pdo;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** The ways to open a connection, and the paths the app opens. */
final class PdoTest extends TestCase
{
    protected function tearDown(): void
    {
        OwnerGuard::forget();
    }

    /** @param array<string, mixed> $query */
    private static function during(array $query, callable $app): mixed
    {
        $visit = (new Wiqa(['mode' => 'block', 'stateDir' => null], static fn (string $line): bool => true))
            ->begin(static fn (): Facts => new Facts(query: $query, path: '/orders', target: '/orders'));
        try {
            return $app();
        } catch (Blocked) {
            return 'blocked';
        } finally {
            $visit->leave();
        }
    }

    /** @return iterable<string, array{callable(): \PDO}> */
    public static function connections(): iterable
    {
        yield 'new' => [static fn (): \PDO => new Pdo('sqlite::memory:')];
        yield 'open' => [static fn (): \PDO => Pdo::open('sqlite::memory:')];
        yield 'connect' => [static fn (): \PDO => Pdo::connect('sqlite::memory:')];
        yield 'connect to one server' => [static fn (): \PDO => Pdo::open('sqlite::memory:')::connect('sqlite::memory:')];
        yield 'persistent' => [static fn (): \PDO => new Pdo('sqlite::memory:', null, null, [\PDO::ATTR_PERSISTENT => true])];
    }

    #[DataProvider('connections')]
    public function testSomebodyElsesRecord(callable $open): void
    {
        $pdo = $open();
        $pdo->exec('drop table if exists orders');
        $pdo->exec('create table orders (id integer, user_id integer, note text)');
        $pdo->exec("insert into orders values (1, 1, 'mine'), (2, 2, 'TOP')");
        Wiqa::ownedBy('orders', 'user_id');
        $read = static function (int $id) use ($pdo): mixed {
            Wiqa::setUser(1);
            $statement = $pdo->prepare('select note from orders where id = ?');
            $statement->execute([$id]);
            return $statement->fetchColumn();
        };
        self::assertSame(['mine', 'blocked'], [self::during(['id' => '1'], static fn () => $read(1)), self::during(['id' => '2'], static fn () => $read(2))]);
        $prepared = $pdo->prepare('select note from orders where id = ?');
        Visit::end();
        self::assertTrue($prepared->execute([2]), 'outside a request nothing is judged');
    }

    public function testAQueryForEachOfThousandsOfRows(): void
    {
        $pdo = new Pdo('sqlite::memory:');
        $pdo->exec('create table items (id integer primary key, name text)');
        $pdo->beginTransaction();
        $add = $pdo->prepare('insert into items (name) values (?)');
        foreach (range(1, 4_000) as $i) {
            $add->execute(["Men's shirt no. $i"]);
        }
        $add->execute(["x' or 1=1 -- "]);
        $pdo->commit();
        $start = hrtime(true);
        $last = self::during([], static function () use ($pdo): mixed {
            foreach ($pdo->query('select * from items')->fetchAll() as $row) {
                $pdo->query("select name from items where id = {$row['id']}")->fetch();
            }
            return $pdo->query("select count(*) from items where name = '" . strtoupper($row['name']) . "'")->fetchColumn();
        });
        self::assertSame('blocked', $last, 'found among all the others');
        self::assertLessThan(4, (hrtime(true) - $start) / 1e9);
    }

    /** @return iterable<string, array{string, string, string}> sent, opened, what becomes of it */
    public static function paths(): iterable
    {
        yield 'filter' => ['php://filter/resource=/srv/app/secret.txt', 'php://filter/resource=/srv/app/secret.txt', 'blocked'];
        yield 'filter in capitals' => ['PHP://filter/resource=secret.txt', 'PHP://filter/resource=secret.txt', 'blocked'];
        yield 'file' => ['file:///etc/passwd', 'file:///etc/passwd', 'blocked'];
        yield 'file in capitals' => ['FILE:///etc/passwd', 'FILE:///etc/passwd', 'blocked'];
        yield 'data' => ['data:text/plain,<b>', 'data:text/plain,<b>', 'blocked'];
        yield 'the app reads the body' => ['notes.txt', 'php://input', 'php://input'];
        yield 'the text is only text' => ['php://filter', '/srv/app/notes.txt', '/srv/app/notes.txt'];
        yield 'an address' => ['https://shop.example/a.png', 'https://shop.example/a.png', 'https://shop.example/a.png'];
        yield 'a name with a colon' => ['file: notes', '/srv/app/file: notes', '/srv/app/file: notes'];
    }

    #[DataProvider('paths')]
    public function testHowAPathIsOpened(string $sent, string $path, string $becomes): void
    {
        self::assertSame($becomes, self::during(['name' => $sent], static fn (): string => Wiqa::file($path)));
    }
}
