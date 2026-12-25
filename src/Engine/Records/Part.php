<?php

declare(strict_types=1);

namespace Wiqa\Engine\Records;

use Wiqa\Engine\Tokens;

/** A SELECT, UPDATE or DELETE in a statement: the tables it reads and what its conditions say. */
final class Part
{
    /** Where the rows go: to the app, as one value into another row, to another part, or to whoever reads the name WITH gives. */
    public const TO_APP = 'app';
    public const NOWHERE = 'nowhere';
    public const TO_PART = 'part';
    public const TO_NAME = 'name';

    /** Words that start the next table of a FROM. */
    public const JOINS = ['join', 'inner', 'left', 'right', 'full', 'cross', 'natural', 'straight_join', ','];
    private const AFTER_TABLES = ['where', 'set', 'order', 'group', 'limit', 'returning', 'for', 'having', 'offset', 'window', 'fetch'];
    /** Pairs of equal columns that are kept. */
    public const MOST_PAIRS = 64;
    /** Records of one table that are read out of one statement. */
    public const MOST_RECORDS = 32;

    /** @var array{string, int|string, int} what the rows go to: one of the four, the part or name, and the parenthesis */
    public array $goesTo = [self::TO_APP, 0, 0];
    public int $filterFrom;
    public int $filterTo;
    public int $tablesTo;
    public string $selected = '';
    /** @var list<int> the names in the WHERE */
    public array $named = [];
    /** @var list<Source> */
    public array $sources = [];
    /** @var list<Join> */
    public array $joins = [];
    /** @var list<array{Column, list<string>}> */
    public array $equal = [];
    /** @var list<array{Column, Column}> columns that hold the same value: o.id = i.order_id */
    public array $same = [];
    /** RIGHT or FULL JOIN: an ON then says nothing about the rows of the tables before it. */
    public bool $turned = false;
    /** More than one place a column without a table's name before it could belong to. */
    private bool $several = false;
    /** @var list<array{Column, list<string>}> conditions in the arms of an OR: the rows they name are among those returned */
    private array $either = [];

    private function __construct(private readonly Reader $r, public readonly int $from, public readonly int $to, private readonly string $verb, public readonly int $tablesFrom)
    {
    }

    public static function read(Reader $r, int $from, int $to): ?self
    {
        $target = null;
        if ($r->is($from, 'update')) {
            $part = new self($r, $from, $to, 'update', $from + 1);
        } elseif ($r->is($from, 'delete') || $r->is($from, 'select')) {
            $verb = $r->is($from, 'delete') ? 'delete' : 'select';
            $at = $r->atTop($from, $to, ['from']);
            if ($at === null) {
                return null;
            }
            // MySQL: DELETE o FROM orders o JOIN ...
            $target = $verb === 'delete' && $at > $from + 1 ? Reader::plain($r->text($from + 1)) : null;
            $part = new self($r, $from, $to, $verb, $at + 1);
            if ($verb === 'select' && $at > $from + 1) {
                $part->selected = $r->between($from + 1, $at);
            }
        } else {
            return null;
        }
        $part->conditions($target);
        return $part;
    }

    public function filters(int $token): bool
    {
        return $token >= $this->filterFrom && $token < $this->filterTo;
    }

    public function reads(int $token): bool
    {
        return $token >= $this->tablesFrom && $token < $this->tablesTo;
    }

    public function readsTable(string $table): bool
    {
        foreach ($this->sources as $source) {
            if ($source->table === $table) {
                return true;
            }
        }
        return false;
    }

    /**
     * Names in the conditions that rows joined by $own have to meet: the WHERE, and each ON that leaves rows out.
     *
     * @param list<int> $own
     * @return list<int>
     */
    public function checks(array $own): array
    {
        $names = $this->named;
        foreach ($this->turned ? [] : $this->joins as $j => $join) {
            if (!$join->outer || in_array($j, $own, true)) {
                array_push($names, ...$join->names);
            }
        }
        return $names;
    }

    /** The SELECT list as it is written. */
    public function handed(): string
    {
        $handed = '';
        for ($i = $this->from + 1; $i < $this->tablesFrom - 1; $i++) {
            $handed .= Reader::plain($this->r->text($i)) . ' ';
        }
        return $handed;
    }

    /**
     * The names a SELECT hands on, and the column behind each.
     *
     * @return array{array<string, ?Column>, false|string|null} null for something worked out; for "*" whose columns they are
     *     (null: of the only table), false when there is none
     */
    public function columns(): array
    {
        [$named, $star, $r] = [[], false, $this->r];
        $at = $this->from + ($r->isAny($this->from + 1, ['distinct', 'all']) ? 2 : 1);
        for ($end = $this->tablesFrom - 1; $at < $end; $at = $next + 1) {
            $next = $r->atTop($at, $end, [',']) ?? $end;
            if ($r->is($next - 1, '*')) {
                // "*", or "o.*": then the column is one of o
                $of = $next - $at === 3 && $r->is($at + 1, '.') ? Reader::plain($r->text($at)) : null;
                $star = $star === false && ($next - $at === 1 || $of !== null) ? $of : $star;
            } elseif ($r->isName($next - 1)) {
                [$after, $column] = $r->column($at) ?? [0, null];
                $alias = $r->is($after, 'as') ? $after + 1 : $after;
                $column = $after === $next || $alias + 1 === $next ? $column : null;
                // "a + b" has no name; "a + b AS id" is something worked out, under this one
                $unnamed = $next - $at > 1 && $r->isKind($next - 2, Tokens::SIGN) && !$r->is($next - 2, ')');
                $name = Reader::plain($r->text($next - 1));
                if (($column !== null || !$unnamed) && !array_key_exists($name, $named)) {
                    $named[$name] = $column;
                }
            }
        }
        return [$named, $star];
    }

    /**
     * @param list<string> $outside names in conditions these rows meet elsewhere
     * @param list<array{Column, list<string>}> $back conditions on these rows where they are read
     * @return list<Record>
     */
    public function records(string $table, array $outside, array $back): array
    {
        $sources = array_values(array_filter($this->sources, static fn (Source $s): bool => $s->table === $table));
        $records = [];
        foreach (array_slice($sources, 0, self::MOST_RECORDS) as $source) {
            $conditions = $this->conditionsOn($source, count($sources) > 1, $back);
            if ($conditions === [] && $this->filterFrom >= $this->filterTo) {
                continue;
            }
            $mentioned = array_map(fn (int $i): string => Reader::plain($this->r->text($i)), $this->checks($source->join === null ? [] : [$source->join]));
            $records[] = new Record($this->verb, $source->written, [...$mentioned, ...$outside], $conditions, $this->selected);
        }
        return $records;
    }

    /**
     * @param list<array{Column, list<string>}> $back
     * @return list<array{Column, list<string>, bool}>
     */
    private function conditionsOn(Source $source, bool $twice, array $back): array
    {
        $ours = fn (Column $c): bool => $c->of === null ? !$this->several
            : $source->alias === $c->of || (!($twice && $source->alias !== null) && $c->of === $source->table);
        $known = [...$this->equal, ...$back];
        foreach ($this->turned ? [] : $this->joins as $j => $join) {
            if (!$join->outer || $source->join === $j) {
                array_push($known, ...$join->equal);
            }
        }
        // o.id = i.order_id AND i.order_id = $1: a column of another table, and the names of ours that equal it
        $equals = [];
        foreach ($this->same as [$a, $b]) {
            foreach ([[$a, $b], [$b, $a]] as [$mine, $other]) {
                if ($ours($mine) && $other->of !== null) {
                    $equals[$other->of . "\0" . Reader::plain($other->name)][] = $mine->name;
                }
            }
        }
        $using = $source->join === null ? [] : $this->joins[$source->join]->using;
        $sure = count($known);
        $conditions = [];
        foreach ([...$known, ...$this->either] as $n => [$column, $values]) {
            $names = $ours($column) || in_array(Reader::plain($column->name), $using, true) ? [$column->name]
                : ($column->of === null ? [] : $equals[$column->of . "\0" . Reader::plain($column->name)] ?? []);
            foreach ($names as $name) {
                $conditions[] = [new Column(null, $name, $column->cast), $values, $n >= $sure];
            }
        }
        return $conditions;
    }

    private function conditions(?string $target): void
    {
        [$r, $to] = [$this->r, $this->to];
        $where = $r->atTop($this->tablesFrom, $to, ['where']);
        $this->filterFrom = $where === null ? $to : $where + 1;
        $this->filterTo = $where === null ? $to : $r->atTop($where + 1, $to, Reader::AFTER_WHERE) ?? $to;
        $this->tablesTo = $r->atTop($this->tablesFrom, $to, self::AFTER_TABLES) ?? $to;
        for ($i = $this->filterFrom; $i < $this->filterTo; $i++) {
            if ($r->isName($i)) {
                $this->named[] = $i;
            }
        }
        $this->tables();
        if ($this->verb !== 'select') {
            // UPDATE a SET ... FROM b, DELETE FROM a USING b: only the rows of a are written
            $this->several = $this->several || count($this->sources) > 1;
            for ($i = $this->tablesFrom; $i < min($this->filterFrom, $to) && !$this->several; $i++) {
                $this->several = $r->isAny($i, ['from', 'using']);
            }
            $this->sources = $target === null ? array_slice($this->sources, 0, 1)
                : array_values(array_filter($this->sources, static fn (Source $s): bool => $s->name() === $target));
        }
        $this->equal = $this->equalities($this->filterFrom, $this->filterTo);
        if ($r->deepest($this->filterFrom, $this->filterTo) <= Reader::MOST_LEVELS) {
            foreach (Conditions::either($r, $this->filterFrom, $this->filterTo) as [$from, $to]) {
                $said = Conditions::equality($r, $from, $to);
                if ($said !== null) {
                    $this->either[] = $said;
                }
            }
        }
    }

    /** FROM and its joins. */
    private function tables(): void
    {
        [$r, $to, $outer] = [$this->r, $this->tablesTo, false];
        for ($at = $this->tablesFrom; $at < $to;) {
            while ($r->isAny($at, ['only', 'lateral'])) {
                $at++;
            }
            [$after, $last] = $r->name($at) ?? [0, 0];
            $table = $after > 0 && $after <= $to && !$r->is($after, '(');
            $next = $r->atTop($at, $to, self::JOINS) ?? $to;
            $on = $r->atTop($at, $next, ['on', 'using']);
            if ($table) {
                $alias = $r->is($after, 'as') ? $after + 1 : $after;
                $has = $alias < $to && $r->isName($alias) && !$r->isAny($alias, Reader::NOT_ALIAS) && !$r->isAny($alias, Reader::AFTER_WHERE);
                $this->sources[] = new Source(Reader::plain($r->text($last)), $r->written($at, $after), $has ? Reader::plain($r->text($alias)) : null,
                    $on === null ? null : count($this->joins), $at);
            } else {
                $this->several = true; // a subquery or a function: its columns can have any name
            }
            if ($on !== null) {
                $this->joins[] = $this->join($outer, $at, $on, $next);
            }
            $at = $next;
            for ($outer = false; ($at < $to && $r->isAny($at, self::JOINS)) || $r->is($at, 'outer'); $at++) {
                $outer = $outer || $r->is($at, 'left');
                $this->turned = $this->turned || $r->isAny($at, ['right', 'full']);
            }
        }
        $this->several = $this->several || count($this->sources) > 1;
    }

    private function join(bool $outer, int $at, int $on, int $next): Join
    {
        $r = $this->r;
        if (!$r->is($on, 'using')) {
            return new Join($outer, $this->equalities($on + 1, $next), [], $at, $on, Conditions::names($r, $on + 1, $next));
        }
        $using = [];
        for ($i = $on + 1; $i < $next; $i++) {
            if ($r->isName($i)) {
                $using[] = Reader::plain($r->text($i));
            }
        }
        return new Join($outer, [], $using, $at, $on, []);
    }

    /**
     * The conditions between two tokens that every row must meet; those between two columns go to $same.
     *
     * @return list<array{Column, list<string>}>
     */
    private function equalities(int $from, int $to): array
    {
        $found = [];
        if ($from >= $to || $this->r->deepest($from, $to) > Reader::MOST_LEVELS) {
            return $found;
        }
        foreach (Conditions::all($this->r, $from, $to) as [$start, $end]) {
            $said = Conditions::equality($this->r, $start, $end);
            $same = $said === null && count($this->same) < self::MOST_PAIRS ? Conditions::same($this->r, $start, $end) : null;
            if ($said !== null) {
                $found[] = $said;
            } elseif ($same !== null) {
                $this->same[] = $same;
            }
        }
        return $found;
    }
}
