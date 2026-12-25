<?php

declare(strict_types=1);

namespace Wiqa\Engine\Records;

/** An ON or USING: what it joins, and what it says. */
final class Join
{
    /**
     * @param list<array{Column, list<string>}> $equal
     * @param list<string> $using
     * @param int $from the first token of what it joins
     * @param int $to where its ON stands
     * @param list<int> $names in its conditions
     */
    public function __construct(
        public readonly bool $outer,
        public readonly array $equal,
        public readonly array $using,
        public readonly int $from,
        public readonly int $to,
        public readonly array $names,
    ) {
    }

    public function holds(int $token): bool
    {
        return $token >= $this->from && $token < $this->to;
    }
}
