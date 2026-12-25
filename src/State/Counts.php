<?php

declare(strict_types=1);

namespace Wiqa\State;

/** Counts something bad per name, and stops the name for a while once it came too often. Off when $most is 0. */
final class Counts
{
    public readonly int $seconds;

    public function __construct(private readonly Store $store, public readonly string $what, public readonly int $most, float $minutes)
    {
        $this->seconds = max(1, (int) round($minutes * 60));
    }

    /** The seconds a name is still stopped for, or 0. */
    public function remaining(string $name): int
    {
        return $this->most > 0 ? max(0, $this->store->read("$this->what $name")[2] - time()) : 0;
    }

    /** Counts one. True when this one stops the name. */
    public function strike(string $name): bool
    {
        if ($this->most <= 0) {
            return false;
        }
        [$now, $stopped] = [time(), false];
        $this->store->change("$this->what $name", function (array $entry) use ($now, &$stopped): array {
            [$times, $since, $until] = $entry;
            if ($times === 0 || ($now - $since > $this->seconds && $until <= $now)) {
                [$times, $since, $until] = [0, $now, 0];
            }
            $times++;
            if ($times >= $this->most && $until <= $now) {
                $stopped = true;
                $until = $now + $this->seconds;
            }
            return [$times, $since, $until, max($until, $since + $this->seconds)];
        });
        return $stopped;
    }

    /** Counts one that is only about to happen. The seconds the name is stopped for when it may not, or 0. */
    public function attempt(string $name): int
    {
        if ($this->most <= 0) {
            return 0;
        }
        [$now, $left] = [time(), 0];
        $this->store->change("$this->what $name", function (array $entry) use ($now, &$left): array {
            [$times, $since] = $entry;
            if ($times === 0 || $now - $since >= $this->seconds) {
                [$times, $since] = [0, $now];
            }
            if ($times >= $this->most) {
                $left = $since + $this->seconds - $now;
                return [$times, $since, $since + $this->seconds, $since + $this->seconds];
            }
            // the last one that may happen starts the time anew: that long nobody tries again
            [$times, $since] = [$times + 1, $times + 1 >= $this->most ? $now : $since];
            return [$times, $since, $times >= $this->most ? $now + $this->seconds : 0, $since + $this->seconds];
        });
        return $left;
    }

    /** An attempt that turned out harmless does not count, nor do those before it when they are forgiven. */
    public function takeBack(string $name, bool $forgive): void
    {
        $this->store->change("$this->what $name", static fn (array $entry): array => $forgive || $entry[0] <= 1
            ? [0, 0, 0, 0] : [$entry[0] - 1, $entry[1], 0, $entry[3]]);
    }

    /** Forgets the count of a name that is not stopped: a login that worked after a typo. */
    public function forgive(string $name): void
    {
        if ($this->most > 0 && $this->store->read("$this->what $name")[0] > 0) {
            $this->store->change("$this->what $name", static fn (array $entry): array => $entry[2] > time() ? $entry : [0, 0, 0, 0]);
        }
    }
}
