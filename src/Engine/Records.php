<?php

declare(strict_types=1);

namespace Wiqa\Engine;

use Wiqa\Engine\Records\Column;
use Wiqa\Engine\Records\Part;
use Wiqa\Engine\Records\Reader;
use Wiqa\Engine\Records\Record;

/**
 * Which record does a statement name? "UPDATE orders SET ... WHERE id = $2" names the order whose id is the second parameter.
 * Who owns it is looked up before the statement runs.
 *
 * Only what can be told for certain: conditions that every row must meet (joined by AND), the arms of an OR, and columns an ON
 * makes equal to them. Anything else gives nothing, and nothing is then checked. The same rules as src/record.rs of the Rust
 * engine.
 */
final class Records
{
    /** Words before a "(SELECT" whose rows are handed on. After IN, EXISTS or = they only decide which other rows are. */
    private const HANDED_ON = ['from', 'join', 'as', 'materialized', 'lateral', 'select', ','];
    /** SELECTs that are read in one statement; more, which nobody writes by hand, are left out. */
    private const MOST_BLOCKS = 32;
    /** Subqueries inside subqueries, and places that read one, that are followed. */
    private const MOST_HANDED = 4;

    /** @var list<Part> */
    private array $parts = [];
    /** @var array<int, array<string, true>|false> names known to be checked after a part; false while they are looked for */
    private array $after = [];

    private function __construct(private readonly Reader $r)
    {
    }

    /**
     * The records a statement names in $table, one per place the table stands.
     *
     * @param string $table its plain name in lower case
     * @return list<Record>
     */
    public static function of(string $sql, string $dialect, string $table): array
    {
        $r = new Reader($sql, $dialect);
        if ($r->several() || self::isDefined($r, $table)) {
            return [];
        }
        $records = new self($r);
        $records->divide();
        $found = [];
        foreach ($records->parts as $p => $part) {
            if ($part->readsTable($table)) {
                $outside = array_keys($records->after($p) + $records->beside($p));
                array_push($found, ...$part->records($table, array_map(strval(...), $outside), $records->handedBack($p, 0)));
            }
        }
        return array_slice($found, 0, self::MOST_BLOCKS);
    }

    /** WITH orders AS (...) SELECT ... FROM orders: the name is no table here. */
    private static function isDefined(Reader $r, string $table): bool
    {
        for ($i = $r->is(0, 'with') ? 1 : $r->count; $i < $r->count; $i++) {
            if ($r->isName($i) && Reader::plain($r->text($i)) === $table) {
                $at = $r->is($i + 1, '(') ? ($r->closes($i + 1) ?? $i) + 1 : $i + 1;
                if ($r->is($at, 'as') && $r->isAny($at + 1, ['(', 'not', 'materialized'])) {
                    return true;
                }
            }
        }
        return false;
    }

    private function divide(): void
    {
        foreach ($this->blocks() as [$from, $to, $open]) {
            $part = Part::read($this->r, $from, $to);
            if ($part === null) {
                continue;
            }
            if ($open !== null) {
                // the innermost part around it; an outer block always comes before the ones inside it
                $around = null;
                foreach ($this->parts as $p => $other) {
                    if ($other->from < $open && $open < $other->to && ($around === null || $other->from > $this->parts[$around]->from)) {
                        $around = $p;
                    }
                }
                // WHERE id IN (SELECT x FROM (SELECT ...) t): decides which rows, is not returned
                if ($around !== null && $this->parts[$around]->filters($open)) {
                    continue;
                }
                $name = $around === null ? $this->nameBefore($open) : null;
                $part->goesTo = match (true) {
                    $around !== null && $this->parts[$around]->reads($open) => [Part::TO_PART, $around, $open],
                    $name !== null => [Part::TO_NAME, $name, 0],
                    default => [Part::NOWHERE, 0, 0],
                };
            }
            $this->parts[] = $part;
        }
    }

    /** @return list<array{int, int, ?int}> each SELECT, UPDATE or DELETE: its first word, the end, and the parenthesis it stands in */
    private function blocks(): array
    {
        [$r, $found] = [$this->r, []];
        $first = $r->isAny(0, ['with', 'insert', 'replace']) ? $r->atTop(1, $r->count, ['select', 'update', 'delete']) : 0;
        if ($first !== null) {
            $this->arms($first, $r->count, null, $found);
        }
        for ($i = 2; $i < $r->count && count($found) < self::MOST_BLOCKS; $i++) {
            if ($r->is($i, 'select') && $r->is($i - 1, '(') && $r->isAny($i - 2, self::HANDED_ON) && ($close = $r->closes($i - 1)) !== null) {
                $this->arms($i, $close, $i - 1, $found);
            }
        }
        return $found;
    }

    /**
     * The SELECTs joined by UNION. What stands behind EXCEPT or INTERSECT is not handed on, so it ends the search.
     *
     * @param list<array{int, int, ?int}> $found
     */
    private function arms(int $from, int $to, ?int $open, array &$found): void
    {
        while (count($found) < self::MOST_BLOCKS) {
            $cut = $this->r->atTop($from, $to, ['union', 'intersect', 'except']);
            $found[] = [$from, $cut ?? $to, $open];
            if ($cut === null || !$this->r->is($cut, 'union')) {
                return;
            }
            $from = $this->r->isAny($cut + 1, ['all', 'distinct']) ? $cut + 2 : $cut + 1;
        }
    }

    /** The name WITH gives to the parenthesis at $open. */
    private function nameBefore(int $open): ?string
    {
        $r = $this->r;
        for ($at = $open - 1; $r->isAny($at, ['not', 'materialized']);) {
            $at--;
        }
        if (!$r->is($at, 'as')) {
            return null;
        }
        $at--;
        $at = $r->is($at, ')') ? ($r->opens($at) ?? 0) - 1 : $at;
        return $r->isName($at) ? Reader::plain($r->text($at)) : null;
    }

    /**
     * Conditions on the rows of a part where they are read, as conditions on its own columns:
     * SELECT ... FROM (SELECT * FROM orders) t WHERE t.id = $1 names the order $1.
     *
     * @return list<array{Column, list<string>}>
     */
    private function handedBack(int $p, int $depth): array
    {
        $part = $this->parts[$p];
        $readers = $depth > self::MOST_HANDED ? [] : $this->readers($p);
        if ($readers === []) {
            return [];
        }
        // a later arm of a UNION goes by the names of the first one, place by place
        for ($first = 0; $this->parts[$first]->goesTo !== $part->goesTo;) {
            $first++;
        }
        $first = $this->parts[$first];
        // the first arm may read no table: SELECT 0 AS id UNION SELECT ...
        if ($first->handed() !== $part->handed() || $this->r->isAny($first->from - 1, ['union', 'all', 'distinct', 'intersect', 'except'])) {
            return [];
        }
        $columns = $part->columns();
        $found = [];
        foreach ($readers as [$to, $name]) {
            array_push($found, ...$this->conditionsAt($to, $name, $columns, $depth));
            $found = array_slice($found, 0, Part::MOST_PAIRS);
        }
        return $found;
    }

    /** @return list<array{int, string}> the parts that read a part's rows, and what they call them */
    private function readers(int $p): array
    {
        $r = $this->r;
        [$kind, $to, $open] = $this->parts[$p]->goesTo;
        if ($kind === Part::TO_PART) {
            $close = $r->closes($open);
            $after = $close === null ? 0 : $close + ($r->is($close + 1, 'as') ? 2 : 1);
            $named = $r->isName($after) && !$r->isAny($after, Reader::NOT_ALIAS) && !$r->isAny($after, Reader::AFTER_WHERE);
            // t(id, x): the names are given anew, in another order than ours
            return $named && $r->is($after + 1, '(') ? [] : [[$to, $named ? Reader::plain($r->text($after)) : '']];
        }
        if ($kind !== Part::TO_NAME) {
            return [];
        }
        for ($i = 0; $i < $r->count; $i++) {
            if ($r->is($i + 1, '(') && $r->isName($i) && Reader::plain($r->text($i)) === $to) {
                return [];
            }
        }
        $readers = [];
        foreach ($this->parts as $q => $other) {
            foreach ($q === $p ? [] : $other->sources as $source) {
                if ($source->table === $to) {
                    $readers[] = [$q, $source->name()];
                }
            }
        }
        return array_slice($readers, 0, self::MOST_HANDED);
    }

    /**
     * @param array{array<string, ?Column>, false|string|null} $columns what the part hands on
     * @return list<array{Column, list<string>}>
     */
    private function conditionsAt(int $to, string $name, array $columns, int $depth): array
    {
        [$reader, $r] = [$this->parts[$to], $this->r];
        for ($i = $reader->tablesFrom; $i < $reader->tablesTo; $i++) {
            if ($r->is($i + 1, '(') && $r->isName($i) && Reader::plain($r->text($i)) === $name) {
                return []; // FROM x t(id, n)
            }
        }
        $alone = $reader->joins === [] && $r->atTop($reader->tablesFrom, $reader->tablesTo, Part::JOINS) === null;
        $ours = static fn (Column $c): bool => $c->of === null ? $alone : $c->of === $name;
        $known = [...$this->handedBack($to, $depth + 1), ...$reader->equal];
        foreach ($reader->turned ? [] : $reader->joins as $join) {
            array_push($known, ...($join->outer ? [] : $join->equal));
        }
        $found = [];
        foreach ($known as [$column, $values]) {
            $equal = [$column];
            foreach ($reader->same as [$a, $b]) {
                array_push($equal, ...($a->is($column) ? [$b] : []), ...($b->is($column) ? [$a] : []));
            }
            foreach ($equal as $one) {
                $own = $ours($one) ? self::behind($columns, $one->name) : null;
                if ($own !== null) {
                    $found[] = [$own->as($column->cast), $values];
                }
            }
            if (count($found) >= Part::MOST_PAIRS) {
                break;
            }
        }
        return $found;
    }

    /**
     * "id", "o.id", "id AS order_id", or any with "*".
     *
     * @param array{array<string, ?Column>, false|string|null} $columns
     */
    private static function behind(array $columns, string $name): ?Column
    {
        [$named, $star] = $columns;
        $plain = Reader::plain($name);
        if (array_key_exists($plain, $named)) {
            return $named[$plain];
        }
        return $star === false ? null : new Column($star, $name);
    }

    /**
     * Names in the conditions the rows of a part have to meet after they left it:
     * SELECT ... FROM (SELECT ... WHERE id = $1) o WHERE o.owner_id = $2
     *
     * @return array<string, true>
     */
    private function after(int $p): array
    {
        if (isset($this->after[$p]) && $this->after[$p] !== false) {
            return $this->after[$p];
        }
        $this->after[$p] = false;
        [$kind, $to, $open] = $this->parts[$p]->goesTo;
        $names = [];
        if ($kind === Part::TO_PART) {
            $own = array_keys(array_filter($this->parts[$to]->joins, static fn ($join): bool => $join->holds($open)));
            $names = $this->metIn($to, $own);
        } elseif ($kind === Part::TO_NAME) {
            $names = $this->metByReaders($to);
        }
        return $this->after[$p] = $names;
    }

    /** @return array<string, true> what every reader of a name checks */
    private function metByReaders(string $name): array
    {
        $readers = array_keys(array_filter($this->parts, static fn (Part $part): bool => $part->readsTable($name)));
        // one that only gives a value to another one leaves none of that one's rows out
        $giving = array_filter($readers, fn (int $q): bool => $this->parts[$q]->goesTo[0] !== Part::NOWHERE);
        $all = null;
        foreach ($giving === [] ? $readers : $giving as $q) {
            if (($this->after[$q] ?? null) === false) {
                continue; // WITH RECURSIVE
            }
            $own = [];
            foreach ($this->parts[$q]->sources as $source) {
                if ($source->table === $name && $source->join !== null) {
                    $own[] = $source->join;
                }
            }
            $names = $this->metIn($q, $own);
            $all = $all === null ? $names : array_intersect_key($all, $names);
        }
        return $all ?? [];
    }

    /**
     * @param list<int> $own
     * @return array<string, true>
     */
    private function metIn(int $p, array $own): array
    {
        $names = $this->names($this->parts[$p]->checks($own)) + $this->beside($p);
        return ($this->after[$p] ?? null) === false ? $names : $names + $this->after($p);
    }

    /**
     * Names checked inside what a part joins its rows to: orders o JOIN (SELECT ... FROM members WHERE owner_id = $2) m ON ...
     *
     * @return array<string, true>
     */
    private function beside(int $p): array
    {
        $me = $this->parts[$p];
        if ($me->turned || $me->joins === []) {
            return [];
        }
        $kept = static function (int $at) use ($me): bool {
            foreach ($me->joins as $join) {
                if ($join->holds($at)) {
                    return !$join->outer;
                }
            }
            return !$me->joins[0]->outer && $at < $me->joins[0]->from;
        };
        $names = [];
        foreach ($this->parts as $part) {
            [$kind, $to, $open] = $part->goesTo;
            $joined = $kind === Part::TO_PART && $to === $p && $kept($open);
            foreach ($kind === Part::TO_NAME ? $me->sources : [] as $source) {
                $joined = $joined || ($source->table === $to && $kept($source->at));
            }
            $names += $joined ? $this->names($part->named) : [];
        }
        return $names;
    }

    /**
     * @param list<int> $tokens
     * @return array<string, true>
     */
    private function names(array $tokens): array
    {
        $names = [];
        foreach ($tokens as $i) {
            $names[Reader::plain($this->r->text($i))] = true;
        }
        return $names;
    }
}
