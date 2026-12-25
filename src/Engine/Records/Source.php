<?php

declare(strict_types=1);

namespace Wiqa\Engine\Records;

/** A table in FROM or JOIN: what it may be called, and which ON belongs to it. */
final class Source
{
    public function __construct(
        public readonly string $table,
        public readonly string $written,
        public readonly ?string $alias,
        public readonly ?int $join,
        public readonly int $at,
    ) {
    }

    public function name(): string
    {
        return $this->alias ?? $this->table;
    }
}
