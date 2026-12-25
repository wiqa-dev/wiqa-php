<?php

declare(strict_types=1);

namespace Wiqa\Engine\Records;

/** A column as written, with the table or alias before it. */
final class Column
{
    /** @param string $cast the type it is read as: CAST(id AS text) or id::text */
    public function __construct(public readonly ?string $of, public readonly string $name, public readonly string $cast = '')
    {
    }

    public function as(string $cast): self
    {
        return new self($this->of, $this->name, $cast);
    }

    public function is(self $other): bool
    {
        return $this->of !== null && $this->of === $other->of && Reader::plain($this->name) === Reader::plain($other->name);
    }
}
