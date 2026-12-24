<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/**
 * Thousands of values looked for in one statement (a list of rows sent at once), or in one statement after another. Reading
 * the statement once per value takes seconds there, so it is read once per length instead: what stands at each place is asked
 * for in a table of the values.
 */
final class Many
{
    private const HEAD = 8;
    /** Values times bytes, and values, up to which PHP's own search is the quicker one. */
    private const ONE_BY_ONE = 20_000_000;
    private const FEW = 1_000;

    private readonly string $from;
    private readonly string $to;
    /** @var array<int, list<string>> the values, by how much of their start the tables go by */
    private array $groups = [];
    /** @var array<int, array{array<int|string, true>, array<int|string, array<int, true>>, int}> */
    private array $tables = [];

    /** @param array<string> $users none empty, all meaningful */
    public function __construct(array $users)
    {
        // Which strings share a place in a PHP table can be worked out ahead, and thousands of them make it slow. Tables here
        // are keyed by the text with its bytes exchanged in an order nobody outside can know.
        $this->from = implode('', array_map(chr(...), range(0, 255)));
        $this->to = (new \Random\Randomizer())->shuffleBytes($this->from);
        foreach ($users as $user) {
            $this->groups[min(self::HEAD, strlen($user))][] = $user;
        }
        ksort($this->groups);
    }

    public function any(): string
    {
        foreach ($this->groups as $group) {
            return $group[0];
        }
        return '';
    }

    /** The first value that changes the statement, or null. */
    public function first(string $sql, Statement $statement): ?string
    {
        $mixed = null;
        foreach ($this->groups as $head => $group) {
            if (count($group) <= self::FEW && count($group) * strlen($sql) <= self::ONE_BY_ONE) {
                $found = $this->oneByOne($group, $statement);
            } else {
                $mixed ??= strtr($sql, $this->from, $this->to);
                $found = $this->atOnce($head, $sql, $mixed, $statement);
            }
            if ($found !== null) {
                return $found;
            }
        }
        return null;
    }

    /** @param list<string> $users */
    private function oneByOne(array $users, Statement $statement): ?string
    {
        foreach ($users as $user) {
            $place = $statement->find($user, 0);
            if ($place !== false && $statement->changedBy($user, $place)) {
                return $user;
            }
        }
        return null;
    }

    private function atOnce(int $head, string $sql, string $mixed, Statement $statement): ?string
    {
        [$known, $lengths, $longest] = $this->tables[$head] ??= $this->table($head);
        $n = strlen($mixed);
        for ($at = 0; $at + $head <= $n; $at++) {
            $some = $lengths[substr($mixed, $at, $head)] ?? null;
            if ($some === null) {
                continue;
            }
            foreach ($some as $length => $_) {
                $statement->spend(1 + ($length >> 8));
                if ($at + $length > $n || !isset($known[substr($mixed, $at, $length)])) {
                    continue;
                }
                $inside = $statement->enclosedUntil($at, $length);
                if ($inside > 0) {
                    // the shorter ones are inside too, and so is everything up to the last place that could reach out
                    $at = max($at, $inside - $longest - 1);
                    break;
                }
                $user = substr($sql, $at, $length);
                if (!$statement->benign($user, $at)) {
                    return $user;
                }
            }
        }
        return null;
    }

    /** @return array{array<int|string, true>, array<int|string, array<int, true>>, int} the values; by their first bytes how long those are; the longest */
    private function table(int $head): array
    {
        $known = [];
        $lengths = [];
        $longest = 0;
        foreach ($this->groups[$head] as $user) {
            $key = strtr($user, $this->from, $this->to);
            $known[$key] = true;
            $lengths[substr($key, 0, $head)][strlen($user)] = true;
            $longest = max($longest, strlen($user));
        }
        foreach ($lengths as &$some) {
            krsort($some);
        }
        return [$known, $lengths, $longest];
    }
}
