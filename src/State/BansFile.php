<?php

declare(strict_types=1);

namespace Wiqa\State;

/**
 * Bans written down, one per line: "<until, in epoch seconds> <address>". Lines are only added, so several apps can share the
 * file; the Node and Python versions write the same.
 */
final class BansFile
{
    /** Bans before the last so many bytes have long ended. */
    private const MOST_READ = 1_000_000;

    /** @param \Closure(string): mixed $warn */
    public function __construct(private readonly string $file, private readonly \Closure $warn)
    {
    }

    public function add(string $ip, int $seconds): void
    {
        if (@file_put_contents($this->file, time() + $seconds . " $ip\n", FILE_APPEND | LOCK_EX) === false) {
            ($this->warn)("wiqa: cannot write bansFile {$this->file}");
        }
    }

    /** The seconds an address is still banned for, or 0. */
    public function remaining(string $ip): int
    {
        $size = is_file($this->file) ? (int) @filesize($this->file) : 0;
        if ($size === 0) {
            return 0;
        }
        $lines = (string) @file_get_contents($this->file, false, null, max(0, $size - self::MOST_READ));
        $left = 0;
        for ($at = strpos($lines, " $ip\n"); $at !== false; $at = strpos($lines, " $ip\n", $at + 1)) {
            $start = (int) strrpos(substr($lines, 0, $at), "\n");
            $left = max($left, (int) trim(substr($lines, $start, $at - $start)) - time());
        }
        return $left;
    }
}
