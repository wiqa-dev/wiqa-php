<?php

declare(strict_types=1);

namespace Wiqa;

/** Who makes this request, as the app said with Wiqa::setUser(). */
final class Owner
{
    public bool $known = false;
    public bool $admin = false;
    /** @var list<string> the values in an owner column that are this user's */
    public array $values = [];
    /** @var array<string, true> records found to be the user's in this request */
    public array $judged = [];

    /** @param list<int|string|\Stringable> $also */
    public function set(int|string|\Stringable $id, array $also, bool $admin): void
    {
        $this->known = true;
        $this->admin = $admin;
        $this->values = array_map(strval(...), [$id, ...$also]);
        $this->judged = [];
    }

    public function has(mixed $value): bool
    {
        return is_scalar($value) && in_array((string) $value, $this->values, true);
    }
}
