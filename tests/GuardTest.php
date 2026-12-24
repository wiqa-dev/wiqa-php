<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\TestCase;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Finding;
use Wiqa\Guard\SqlGuard;
use Wiqa\Visit;
use Wiqa\Wiqa;

final class GuardTest extends TestCase
{
    /** @var list<string> */
    private array $log = [];

    protected function tearDown(): void
    {
        Visit::end();
    }

    private function visit(string $mode, string ...$sent): Visit
    {
        Visit::end();
        $wiqa = new Wiqa(['mode' => $mode], function (string $line): void {
            $this->log[] = $line;
        });
        return $wiqa->begin(static fn (): Facts => new Facts(path: "/a\nb", query: $sent, peer: '10.0.0.9'));
    }

    private static function stops(string $sql, string $driver = 'mysql'): bool
    {
        try {
            SqlGuard::check($sql, $driver);
            return false;
        } catch (Blocked) {
            return true;
        }
    }

    public function testBlockStopsAndMonitorOnlyLogsOnce(): void
    {
        $this->visit('monitor', '1 or 1=1');
        self::assertFalse(self::stops('select * from t where id = 1 or 1=1'));
        self::assertFalse(self::stops('select a from t where id = 1 or 1=1'));
        self::assertCount(1, $this->log);
        $visit = $this->visit('block', '1 or 1=1');
        self::assertTrue(self::stops('select * from t where id = 1 or 1=1'));
        self::assertTrue(self::stops('select * from t where id = 1 or 1=1'), 'asked again');
        self::assertEquals(new Finding('sql-injection', 'sql.mysql', 'structure-change'), $visit->blocked());
        self::assertCount(2, $this->log);
        self::assertStringContainsString("wiqa block sql-injection /a?b sql.mysql op=structure-change ip=10.0.0.9 ref={$visit->reference()}", $this->log[1]);
        self::assertStringNotContainsString('1=1', implode('', $this->log));
    }

    public function testOutsideARequestNothingIsJudged(): void
    {
        self::assertFalse(self::stops('select * from t where id = 1 or 1=1'));
    }

    public function testLettersInAnyCaseAreFound(): void
    {
        $this->visit('block', "x' Or 1=1 -- ");
        self::assertTrue(self::stops("select * from t where a = 'X' OR 1=1 -- '"));
        self::assertTrue(self::stops("select * from t where a = 'x' or 1=1 -- '"));
    }

    public function testSignsAndWordsMostStatementsHoldAreNoAttack(): void
    {
        $this->visit('block', "'", '"', '`', '-', ' ; ', 'is null', 'Order By', 'select * from', '* ', 'select', 'or');
        self::assertFalse(self::stops('select * from "t" where "a" = ? and "gone" is null and b = \'x\' or c = d - 1 order by "id"; ', 'pgsql'));
        self::assertFalse(self::stops('select * from `t` where `a` = ? and `gone` is null order by `id`'));
    }

    public function testWhatIsReallyAnAttackIsNotAmongThem(): void
    {
        foreach (['null is null', "' or '", '--', '1;', "''='"] as $attack) {
            $this->visit('block', $attack, "'");
            self::assertTrue(self::stops("select * from t where id = $attack "), $attack);
        }
    }

    public function testAMistakeOfWiqasOwnNeverReachesTheAppInMonitor(): void
    {
        $broken = static fn (Visit $visit) => throw new \LogicException('oops');
        $this->visit('monitor');
        Visit::judge('test', $broken);
        Visit::judge('test', $broken);
        self::assertCount(1, $this->log);
        self::assertStringContainsString('internal error in test', $this->log[0]);
        $this->visit('block');
        $this->expectException(\LogicException::class);
        Visit::judge('test', $broken);
    }

    public function testSettingsAreCheckedAtStart(): void
    {
        new Wiqa(['blockmessage' => 'x'], function (string $line): void {
            $this->log[] = $line;
        });
        self::assertStringContainsString("Did you mean 'blockMessage'?", $this->log[0]);
        $this->expectException(\InvalidArgumentException::class);
        new Wiqa(['mode' => 'blok']);
    }
}
