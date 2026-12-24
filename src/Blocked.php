<?php

declare(strict_types=1);

namespace Wiqa;

/** Thrown in place of a dangerous call. The visitor gets the 403 even when the app catches it. */
final class Blocked extends \RuntimeException
{
    public function __construct(public readonly Finding $finding)
    {
        parent::__construct("blocked by wiqa: {$finding->kind} at {$finding->location}", 403);
    }

    /** Laravel asks this before it logs an exception: the finding is in the log already. */
    public function report(): bool
    {
        return true;
    }
}
