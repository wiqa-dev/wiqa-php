<?php

declare(strict_types=1);

namespace Wiqa\Engine\Records;

/** A record of one table that a statement names. */
final class Record
{
    /**
     * @param string $table as written, quotes and schema included
     * @param list<string> $mentioned columns named by the conditions these rows have to meet, here and where the rows are handed
     *     on to. The owner among them is the app's own check.
     * @param list<array{Column, list<string>, bool}> $conditions the column, the values it must equal (one, or an IN list), and
     *     whether it stands in an arm of an OR
     * @param string $selected what a SELECT reads, as written
     */
    public function __construct(
        public readonly string $verb,
        public readonly string $table,
        public readonly array $mentioned,
        public readonly array $conditions,
        public readonly string $selected,
    ) {
    }
}
