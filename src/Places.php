<?php

declare(strict_types=1);

namespace Wiqa;

/** Which of thousands of texts stand in a statement, without looking for each: what stands at each place is asked for in a table. */
final class Places
{
    private const HEAD = 8;

    private readonly string $from;
    private readonly string $to;
    /** @var array<int|string, list<int>> the numbers of the texts, by the text */
    private array $known = [];
    /** @var array<int, array<int|string, array<int, true>>> the lengths of the texts that start so, by the length of the start */
    private array $starts = [];
    private int $count = 0;

    public function __construct()
    {
        // which strings share a place in a PHP table can be worked out ahead, so the bytes are exchanged in an order nobody knows
        $this->from = implode('', array_map(chr(...), range(0, 255)));
        $this->to = (new \Random\Randomizer())->shuffleBytes($this->from);
    }

    public function count(): int
    {
        return $this->count;
    }

    public function add(string $text): void
    {
        $key = strtr($text, $this->from, $this->to);
        $head = min(self::HEAD, strlen($key));
        $this->known[$key][] = $this->count++;
        $this->starts[$head][substr($key, 0, $head)][strlen($key)] = true;
    }

    /** @return list<int> the numbers of those that stand in it, from this one on */
    public function within(string $sql, int $from): array
    {
        $mixed = strtr($sql, $this->from, $this->to);
        $n = strlen($mixed);
        $found = [];
        foreach ($this->starts as $head => $starts) {
            for ($at = 0; $at + $head <= $n; $at++) {
                foreach ($starts[substr($mixed, $at, $head)] ?? [] as $length => $_) {
                    foreach ($at + $length <= $n ? $this->known[substr($mixed, $at, $length)] ?? [] : [] as $number) {
                        if ($number >= $from) {
                            $found[$number] = true;
                        }
                    }
                }
            }
        }
        ksort($found);
        return array_keys($found);
    }
}
