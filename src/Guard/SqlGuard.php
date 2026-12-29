<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Engine\Many;
use Wiqa\Engine\Sql;
use Wiqa\Finding;
use Wiqa\ReadBack;
use Wiqa\Visit;

/** Judges a statement right before the database gets it. */
final class SqlGuard
{
    /** How PDO and Laravel name a server, where the engine has another name for it. */
    private const DIALECTS = [
        'pgsql' => 'postgresql', 'sqlsrv' => 'mssql', 'dblib' => 'mssql', 'odbc' => '', 'oci' => 'oracle', 'cubrid' => '',
    ];
    /**
     * Texts people type that most statements hold too: quotes stand around every name Laravel writes, and "is null" in every
     * query on a table with soft deletes. PHP forgets the statements it has seen, so these are known by themselves. None of
     * them can carry an attack alone: what a second value adds is judged by itself.
     */
    private const COMMON = [
        "'" => true, '"' => true, '`' => true, '-' => true, '/' => true, '|' => true, ';' => true,
        'is null' => true, 'is not null' => true, 'not null' => true, 'order by' => true, 'group by' => true, 'insert into' => true,
        'delete from' => true, 'select *' => true, 'select * from' => true, 'select distinct' => true, 'left join' => true, 'inner join' => true,
    ];
    /** Signs alone, without a quote or a comment among them, and the ends Eloquent gives its queries. */
    private const EVERYDAY = '/^(?:[()=<>*?,.\s]+|(?:select )?count\(\*\)(?: as aggregate)?|limit \d+(?: offset \d+)?|offset \d+)$/D';

    private const FEW = 1_000;

    /** The engine's name for a server, from the one PDO, Laravel or Doctrine gives it. */
    public static function dialect(string $driver): string
    {
        return self::DIALECTS[$driver] ?? $driver;
    }

    /** @param string $dialect from dialect() */
    public static function check(string $sql, string $dialect): void
    {
        if (Visit::current()?->isAgain($sql, $dialect) === true) {
            return;
        }
        Visit::judge('sql', static function (Visit $visit) use ($sql, $dialect): void {
            $judged = $visit->passed("$dialect $sql");
            if ($judged === Visit::FOR_GOOD || ($judged !== null && $judged === $visit->stored->count())) {
                return;
            }
            $finding = $judged === null && $visit->mayChange($sql) ? Sql::check($sql, self::judged($visit), $dialect, true, self::long($visit, strlen($sql))) : null;
            if ($finding !== null && !$visit->handle($finding)) {
                return;
            }
            $asksStored = ReadBack::mayStandIn($sql);
            $stored = $asksStored ? self::worth($visit->notSent($visit->stored->within($sql, $judged ?? 0))) : [];
            $second = $stored === [] ? null : Sql::check($sql, $stored, $dialect, true);
            if ($second !== null) {
                $visit->handle(new Finding('second-order-injection', $second->location, $second->kind));
            } elseif ($finding === null) {
                $visit->passStatement($sql, $dialect, $asksStored ? $visit->stored->count() : Visit::FOR_GOOD);
            }
        });
    }

    /** @return list<string>|Many */
    private static function judged(Visit $visit): array|Many
    {
        return $visit->derived('sql', static function (array $texts): array|Many {
            $judged = self::worth($texts);
            return count($judged) > self::FEW ? new Many($judged) : $judged;
        });
    }

    /**
     * @param list<string> $texts
     * @return list<string> those that can be an attack, in lower case
     */
    private static function worth(array $texts): array
    {
        $judged = [];
        foreach ($texts as $text) {
            $text = strtolower($text);
            if (!isset(self::COMMON[$text]) && Sql::meaningful($text) && preg_match(self::EVERYDAY, $text) !== 1) {
                $judged[] = $text;
            }
        }
        return $judged;
    }

    /** @return iterable<string> */
    private static function long(Visit $visit, int $most): iterable
    {
        foreach ($visit->inputs()->long($most) as $text) {
            yield strtolower($text);
        }
    }
}
