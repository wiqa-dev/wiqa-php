<?php

declare(strict_types=1);

namespace Wiqa\Engine\Records;

use Wiqa\Engine\Tokens;

/** What the conditions in a WHERE or an ON say: only what can be told for certain. */
final class Conditions
{
    /**
     * Every condition joined by AND between two tokens, inside plain parentheses too.
     *
     * @return iterable<array{int, int}>
     */
    public static function all(Reader $r, int $from, int $to): iterable
    {
        foreach (self::parts($r, $from, $to) as [$start, $end]) {
            if ($r->is($start, '(') && $end > $start + 1 && $r->closes($start) === $end - 1) {
                yield from self::all($r, $start + 1, $end - 1);
            } else {
                yield [$start, $end];
            }
        }
    }

    /**
     * WHERE id = $1 OR slug = $2: each arm of an OR brings its rows, whatever the others say. The conditions in the arms.
     *
     * @return iterable<array{int, int}>
     */
    public static function either(Reader $r, int $from, int $to): iterable
    {
        $starts = [$from];
        for ($at = $from; ($or = $r->atTop($at, $to, ['or', 'xor', '|'])) !== null; $at = $or + 1) {
            if (!$r->is($or, 'or')) {
                return;
            }
            $starts[] = $or + 1;
        }
        if (count($starts) > 1) {
            foreach ($starts as $n => $start) {
                $end = ($starts[$n + 1] ?? $to + 1) - 1;
                yield from self::all($r, $start, $end);
                yield from self::either($r, $start, $end);
            }
            return;
        }
        foreach (self::parts($r, $from, $to) as [$start, $end]) {
            if ($r->is($start, '(') && $end > $start + 1 && $r->closes($start) === $end - 1) {
                yield from self::either($r, $start + 1, $end - 1);
            }
        }
    }

    /**
     * column = value, value = column, column IN (values), column BETWEEN value AND value (both ends are among the rows).
     *
     * @return array{Column, list<string>}|null
     */
    public static function equality(Reader $r, int $from, int $to): ?array
    {
        [$next, $column] = $r->columnRead($from) ?? [0, null];
        if ($column !== null) {
            $values = match (true) {
                $r->is($next, '=') => self::equals($r, $r->is($next + 1, '=') ? $next + 2 : $next + 1, $to),
                $r->is($next, 'between') => self::between($r, $next, $to),
                $r->is($next, 'in') && $r->is($next + 1, '(') => self::in($r, $next + 2, $to),
                default => null,
            };
            $said = $r->is($next, '=') || $r->is($next, 'between') || ($r->is($next, 'in') && $r->is($next + 1, '('));
            if ($values !== null || $said || !$r->is($from, 'cast')) {
                return $values === null ? null : [$column, $values];
            }
        }
        [$next, $value] = $r->valueRead($from) ?? [0, null];
        if ($value === null || !$r->is($next, '=')) {
            return null;
        }
        [$end, $column] = $r->columnRead($next + 1) ?? [0, null];
        return $column !== null && $end === $to ? [$column, [$value]] : null;
    }

    /**
     * column = column, and nothing else.
     *
     * @return array{Column, Column}|null
     */
    public static function same(Reader $r, int $from, int $to): ?array
    {
        [$next, $a] = $r->column($from) ?? [0, null];
        [$end, $b] = $a !== null && $r->is($next, '=') ? $r->column($next + 1) ?? [0, null] : [0, null];
        return $b !== null && $end === $to ? [$a, $b] : null;
    }

    /**
     * The names between two tokens, without those of "column = column", which joins and checks nothing.
     *
     * @return list<int>
     */
    public static function names(Reader $r, int $from, int $to): array
    {
        $joining = [];
        if ($r->deepest($from, $to) <= Reader::MOST_LEVELS) {
            foreach (self::all($r, $from, $to) as [$start, $end]) {
                if (self::same($r, $start, $end) !== null) {
                    $joining += array_fill_keys(range($start, $end - 1), true);
                }
            }
        }
        $names = [];
        for ($i = $from; $i < $to; $i++) {
            if ($r->isName($i) && !isset($joining[$i])) {
                $names[] = $i;
            }
        }
        return $names;
    }

    /** @return iterable<array{int, int}> the conditions joined by AND, with parentheses left as they are; none when an OR is among them */
    private static function parts(Reader $r, int $from, int $to): iterable
    {
        [$depth, $between, $cuts] = [0, false, [$from]];
        for ($i = $from; $i < $to; $i++) {
            $depth += $r->is($i, '(') ? 1 : ($r->is($i, ')') ? -1 : 0);
            if ($depth !== 0) {
                continue;
            }
            if ($r->isAny($i, ['or', 'xor', '|'])) {
                return;
            }
            if ($r->is($i, 'between')) {
                $between = true;
            } elseif ($r->is($i, 'and')) {
                if (!$between) {
                    $cuts[] = $i + 1;
                }
                $between = false;
            }
        }
        foreach ($cuts as $n => $start) {
            yield [$start, ($cuts[$n + 1] ?? $to + 1) - 1];
        }
    }

    /** @return list<string>|null */
    private static function equals(Reader $r, int $at, int $to): ?array
    {
        // PostgreSQL: id = ANY($1), the whole list in one parameter
        if ($r->is($at, 'any') && $r->is($at + 1, '(')) {
            $value = $r->value($at + 2);
            $whole = $value !== null && $r->is($to - 1, ')') && $r->closes($at + 1) === $to - 1;
            return $whole && ($to - 1 === $at + 3 || self::ends($r, $at + 3, $to)) ? [$value] : null;
        }
        [$after, $value] = $r->valueRead($at) ?? [0, null];
        return $value !== null && self::ends($r, $after, $to) ? [$value] : null;
    }

    /** A cast after the value ("$1::int") is fine. */
    private static function ends(Reader $r, int $i, int $to): bool
    {
        return $i === $to || ($r->is($i, ':') && ($r->is($i + 1, ':') || $r->isKind($i + 1, Tokens::PARAMETER)));
    }

    /** @return list<string>|null */
    private static function between(Reader $r, int $between, int $to): ?array
    {
        $and = $r->atTop($between + 1, $to, ['and']);
        $low = $and === null ? null : $r->valueRead($between + 1);
        $high = $and === null ? null : $r->valueRead($and + 1);
        $cast = static fn (int $i, int $end): bool => $i === $end || ($r->is($i, ':') && $r->is($i + 1, ':'));
        return $low !== null && $high !== null && $cast($low[0], $and) && $cast($high[0], $to) ? [$low[1], $high[1]] : null;
    }

    /** @return list<string>|null */
    private static function in(Reader $r, int $i, int $to): ?array
    {
        $values = [];
        while ($i < $to) {
            [$i, $value] = $r->valueRead($i) ?? [0, null];
            if ($value === null) {
                return null;
            }
            $values[] = $value;
            if ($r->is($i, ':')) {
                while ($i < $to && !$r->isAny($i, [',', ')'])) {
                    $i++;
                }
            }
            if ($r->is($i, ')')) {
                return $i + 1 === $to ? $values : null;
            }
            if (!$r->is($i, ',')) {
                return null;
            }
            $i++;
        }
        return null;
    }
}
