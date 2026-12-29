<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Visit;

/** All that is judged about a statement, for whatever sends it to the database: PDO, Laravel, Doctrine. */
final class DatabaseGuard
{
    /** The text of a statement, before it is prepared or run. */
    public static function statement(string $sql, string $driver): void
    {
        SqlGuard::check($sql, SqlGuard::dialect($driver));
    }

    /**
     * What it writes and whose records it names, right before it runs.
     *
     * @param array<int|string, mixed> $values bound to it: by place from 0, or by name
     * @param callable(string, list<mixed>): iterable<array<string, mixed>> $ask runs a SELECT on the same connection
     */
    public static function values(string $sql, string $driver, array $values, callable $ask): void
    {
        if (Visit::current() === null) {
            return;
        }
        $dialect = SqlGuard::dialect($driver);
        $sql = str_replace('??', '@@', $sql); // how PDO writes an operator with a "?" in it: no place for a value
        MassGuard::check($sql, $dialect, $values);
        OwnerGuard::check($sql, $dialect, $values, $ask);
    }

    /** Keeps text that comes back, to know it again when the app puts it into a statement by hand. */
    public static function readBack(mixed $rows, bool $changes = false): void
    {
        Visit::current()?->stored->add($rows, $changes);
    }
}
