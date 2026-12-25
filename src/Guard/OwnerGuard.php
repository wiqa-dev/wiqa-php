<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Engine\Records;
use Wiqa\Engine\Records\Reader;
use Wiqa\Engine\Records\Record;
use Wiqa\Finding;
use Wiqa\Ids;
use Wiqa\Visit;

/**
 * Records of somebody else (IDOR). "UPDATE orders SET ... WHERE id = ?" names one order. When that id is one the visitor sent,
 * its owner is read first, on the same connection, and the statement runs only if the order is theirs. A statement that asks
 * about the owner itself (... AND user_id = ?) is the app doing the check, and is left alone. Nothing is judged by its number:
 * 1050, 1051, 1052 are fine when all three are yours.
 *
 * The app says who asks with Wiqa::setUser() and whose records are whose with Wiqa::ownedBy().
 */
final class OwnerGuard
{
    private const KIND = 'idor';
    private const RECORD_KEYS = ['_id', 'id', 'uuid', 'pk', 'rowid'];
    /** From so many values on whole numbers are written into the question: servers take only so many parameters. */
    private const MANY = 1_000;
    private const HOUR = 3_600;
    private const DAY = 86_400;
    private const ENOUGH_REQUESTS = 100;
    /** SQLSTATE of PostgreSQL, and of MySQL and SQL Server */
    private const NO_COLUMN = ['42703', '42S22'];
    /** SQLite and Oracle have no state for it. Neither repeats a value in this message. */
    private const SAYS_NO_COLUMN = '/^(?:SQLSTATE\[HY000\](?: \[\d+\])?: General error: \d+ )?(?:no such column:|(?:OCI\w+: )?ORA-00904:)/';

    /** @var array<string, OwnerRule> by table */
    private static array $rules = [];

    public static function declare(string $target, string $column, ?\Closure $sharedIf, bool $monitor): void
    {
        $rule = OwnerRule::for($target, $column, $sharedIf, $monitor);
        self::$rules[$rule->table] = $rule;
    }

    public static function forget(): void
    {
        self::$rules = [];
    }

    /** Some request says who asks: the app does call setUser(). */
    public static function noteUser(Visit $visit): void
    {
        if (self::$rules !== []) {
            $visit->wiqa->store->first('user known', self::DAY);
        }
    }

    /**
     * @param array<int|string, mixed> $values
     * @param callable(string, list<mixed>): iterable<array<string, mixed>> $ask
     */
    public static function check(string $sql, string $dialect, array $values, callable $ask): void
    {
        if (self::$rules === []) {
            return;
        }
        Visit::judge('owner', static function (Visit $visit) use ($sql, $dialect, $values, $ask): void {
            if (!$visit->owner->known) {
                self::countUnknown($visit);
            } elseif (!$visit->owner->admin) {
                foreach (self::$rules as $rule) {
                    if (stripos($sql, $rule->table) === false || $visit->wiqa->store->read($rule->mark())[0] > 0) {
                        continue;
                    }
                    foreach (Records::of($sql, $dialect, $rule->table) as $record) {
                        self::judge($visit, $rule, $record, $dialect, $values, $ask);
                    }
                }
            }
        });
    }

    /** @param array<int|string, mixed> $values */
    private static function judge(Visit $visit, OwnerRule $rule, Record $record, string $dialect, array $values, callable $ask): void
    {
        if (in_array($rule->column, $record->mentioned, true)) {
            self::judgeFilter($visit, $rule, $record, $values);
            return;
        }
        $keys = [...self::RECORD_KEYS, ...$rule->keys];
        $naming = array_filter($record->conditions, static fn (array $one): bool => in_array(Reader::plain($one[0]->name), $keys, true));
        // a condition every row must meet says it all; without one, each arm of an OR brings its own record
        $sure = array_filter($naming, static fn (array $one): bool => !$one[2]);
        $asked = [];
        foreach ($sure === [] ? $naming : [reset($sure)] as [$column, $written]) {
            $read = $column->cast === '' ? $column->name : "CAST($column->name AS $column->cast)";
            foreach ($written as $one) {
                $value = self::valueOf($one, $values);
                $cast = explode(Reader::CAST, $one, 2)[1] ?? '';
                $mark = "$rule->table $read $cast " . get_debug_type($value) . ' ' . (is_scalar($value) ? $value : '');
                if ($value !== null && !isset($visit->owner->judged[$mark]) && Ids::of($visit)->has($value)) {
                    $asked[$read][$mark] = [$value, $cast];
                }
            }
        }
        if ($asked !== []) {
            self::ask($visit, $rule, $record->table, reset($naming)[0]->name, $asked, $dialect, $ask);
        }
    }

    /**
     * WHERE user_id = ? with another user's id that the visitor sent. An arm of an OR says nothing for certain.
     *
     * @param array<int|string, mixed> $values
     */
    private static function judgeFilter(Visit $visit, OwnerRule $rule, Record $record, array $values): void
    {
        [$own, $named] = [false, false];
        foreach ($record->conditions as [$column, $written, $either]) {
            if ($either || Reader::plain($column->name) !== $rule->column) {
                continue;
            }
            foreach ($written as $one) {
                $value = self::valueOf($one, $values);
                $own = $own || $visit->owner->has($value);
                $named = $named || Ids::of($visit)->has($value);
            }
        }
        if ($named && !$own) {
            self::emit($visit, $rule, 'other-owner-filter');
        }
    }

    /** @param array<string, array<string, array{mixed, string}>> $asked the column as it is compared => what it is compared to */
    private static function ask(Visit $visit, OwnerRule $rule, string $table, string $like, array $asked, string $dialect, callable $ask): void
    {
        $all = array_merge(...array_map(array_values(...), array_values($asked)));
        $inline = count($all) > self::MANY && array_filter($all, static fn (array $one): bool => !self::isWhole($one[0])) === [];
        $conditions = [];
        foreach ($asked as $read => $some) {
            $marks = array_map(static function (array $one) use ($inline): string {
                $mark = $inline ? (string) (int) $one[0] : '?';
                return $one[1] === '' ? $mark : "CAST($mark AS $one[1])";
            }, array_values($some));
            $conditions[] = "$read IN (" . implode(', ', $marks) . ')';
        }
        $wanted = $rule->sharedIf === null ? self::quoted($rule->column, $like, $dialect) . ' AS wiqa_owner' : '*';
        try {
            $rows = Visit::quietly(static fn (): iterable => $ask(
                "SELECT $wanted FROM $table WHERE " . implode(' OR ', $conditions),
                $inline ? [] : array_column($all, 0),
            ));
        } catch (\Throwable $error) {
            self::failed($visit, $rule, $error);
            return;
        }
        foreach ($rows as $row) {
            $row = (array) $row;
            $owner = $row['wiqa_owner'] ?? $row[$rule->column] ?? null;
            if ($owner !== null && !$visit->owner->has($owner) && !Visit::quietly(static fn (): bool => $rule->isShared($row))) {
                self::emit($visit, $rule, 'other-owner');
            }
        }
        foreach ($asked as $some) {
            $visit->owner->judged += array_fill_keys(array_keys($some), true);
        }
    }

    /**
     * A server that says the column does not exist turns the rule off for a while: asking again would only break the app's
     * transaction. After anything else nobody knows whose record it is, so in block mode the statement does not run.
     */
    private static function failed(Visit $visit, OwnerRule $rule, \Throwable $error): void
    {
        $says = " ({$error->getMessage()})";
        if (self::isAboutColumn($error, $rule->column)) {
            if ($visit->wiqa->store->first($rule->mark(), self::HOUR)) {
                $visit->wiqa->say("wiqa: $rule->table has no column $rule->column$says, so ownedBy('$rule->table', '$rule->column') does nothing");
            }
            return;
        }
        if ($visit->blocks() && !$rule->monitor && !$visit->spares(self::KIND)) {
            throw $error;
        }
        $visit->wiqa->say("wiqa: the owner of $rule->table could not be read$says, so this statement ran unchecked");
    }

    /**
     * The error's own code says so. Its text alone does not: "invalid input syntax for type integer: \"user_id\"" repeats what a
     * visitor sent.
     */
    private static function isAboutColumn(\Throwable $error, string $column): bool
    {
        for ($cause = $error; $cause !== null; $cause = $cause->getPrevious()) {
            $state = match (true) {
                $cause instanceof \PDOException => $cause->errorInfo[0] ?? $cause->getCode(),
                method_exists($cause, 'getSQLState') => $cause->getSQLState(),
                default => '',
            };
            $text = $cause->getMessage();
            if ((in_array($state, self::NO_COLUMN, true) || preg_match(self::SAYS_NO_COLUMN, $text) === 1) && stripos($text, $column) !== false) {
                return true;
            }
        }
        return false;
    }

    private static function emit(Visit $visit, OwnerRule $rule, string $detail): void
    {
        $finding = new Finding(self::KIND, "sql.$rule->table", $detail);
        $rule->monitor ? $visit->note($finding) : $visit->handle($finding);
    }

    /** ownedBy() without setUser() protects nothing, and nothing else would show it. */
    private static function countUnknown(Visit $visit): void
    {
        $visit->derived('unknown user', static function () use ($visit): bool {
            $store = $visit->wiqa->store;
            if ($store->read('user known')[0] > 0 || $store->read('user unknown')[0] >= self::ENOUGH_REQUESTS) {
                return true;
            }
            $now = time();
            $times = $store->change('user unknown', static fn (array $entry): array => [$entry[0] + 1, $now, 0, $now + self::DAY])[0] ?? 0;
            if ($times === self::ENOUGH_REQUESTS) {
                $visit->wiqa->say('wiqa: ownedBy is set, but ' . self::ENOUGH_REQUESTS . ' requests used the database and none of them called '
                    . 'Wiqa::setUser($id), so no record has been checked. Call it where the app signs the user in (if these visitors had no account, all is well).');
            }
            return true;
        });
    }

    /** @param array<int|string, mixed> $values */
    private static function valueOf(string $written, array $values): mixed
    {
        $token = explode(Reader::CAST, $written, 2)[0];
        $text = substr($token, 1);
        $value = match ($token[0]) {
            'p' => $values[(int) $text] ?? null,
            'n' => $values[$text] ?? $values[substr($text, 1)] ?? null,
            default => str_ends_with($text, "'") ? str_replace("''", "'", substr($text, strpos($text, "'") + 1, -1)) : $text,
        };
        return $value instanceof \Stringable ? (string) $value : (is_int($value) || is_string($value) ? $value : null);
    }

    private static function isWhole(mixed $value): bool
    {
        return is_int($value) || (string) (int) $value === $value;
    }

    /** Written like the statement's own column: in quotes when it is, or when it has to be. */
    private static function quoted(string $name, string $like, string $dialect): string
    {
        [$open, $close] = match (true) {
            // to SQLite a "name" that is no column is a text, and every record would then be somebody else's
            $dialect === 'sqlite' => ['`', '`'],
            str_contains('"`', $like[0]) => [$like[0], $like[0]],
            $like[0] === '[' => ['[', ']'],
            preg_match('/^[a-z_][a-z0-9_]*$/D', $name) === 1 => ['', ''],
            $dialect === 'mysql' || $dialect === 'mariadb' => ['`', '`'],
            default => ['"', '"'],
        };
        return $open . $name . $close;
    }
}
