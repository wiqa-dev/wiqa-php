<?php

declare(strict_types=1);

namespace Wiqa;

/** What kind of attack, where it hit, and a short class of the payload. Never what the user typed. */
final readonly class Finding
{
    public function __construct(public string $kind, public string $location, public string $detail)
    {
    }

    public function key(): string
    {
        return "{$this->kind}|{$this->location}|{$this->detail}";
    }
}
