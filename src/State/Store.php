<?php

declare(strict_types=1);

namespace Wiqa\State;

/**
 * What has to be known from one request to the next: counts of attacks and of failed logins. PHP forgets everything after a
 * request, so it is kept in small files that all its processes share. Names are hashed: no address or account is written down.
 */
final class Store
{
    private const MOST_LINES = 2_000;
    private const NOTHING = [0, 0, 0, 0];

    private bool $failed = false;

    /** @param \Closure(string): mixed $warn */
    public function __construct(private readonly string $dir, private readonly \Closure $warn)
    {
    }

    /** @return array{int, int, int, int} times counted, since when, stopped until, and kept until */
    public function read(string $name): array
    {
        [$file, $mark] = $this->place($name);
        $handle = is_file($file) ? $this->open($file, 'rb') : null;
        if ($handle === null) {
            return self::NOTHING;
        }
        flock($handle, LOCK_SH);
        $lines = "\n" . stream_get_contents($handle);
        fclose($handle);
        $at = strpos($lines, "\n$mark ");
        $entry = $at === false ? null : self::parse(substr($lines, $at + 1, strcspn($lines, "\n", $at + 1)));
        return $entry !== null && $entry[1][3] > time() ? $entry[1] : self::NOTHING;
    }

    /**
     * Changes one entry while no other process can.
     *
     * @param callable(array{int, int, int, int}): array{int, int, int, int} $change
     * @return array{int, int, int, int}|null null when nothing can be kept
     */
    public function change(string $name, callable $change): ?array
    {
        [$file, $mark] = $this->place($name);
        $handle = $this->open($file, 'c+b');
        if ($handle === null) {
            return null;
        }
        flock($handle, LOCK_EX);
        $entries = [];
        foreach (explode("\n", (string) stream_get_contents($handle)) as $line) {
            $entry = self::parse($line);
            if ($entry !== null && $entry[1][3] > time()) {
                $entries[$entry[0]] = $entry[1];
            }
        }
        $changed = $entries[$mark] = $change($entries[$mark] ?? self::NOTHING);
        if (count($entries) > self::MOST_LINES) {
            uasort($entries, static fn (array $a, array $b): int => [$b[2], $b[1]] <=> [$a[2], $a[1]]);
            $entries = array_slice($entries, 0, self::MOST_LINES * 3 >> 2, true) + [$mark => $changed];
        }
        $lines = '';
        foreach ($entries as $key => $entry) {
            $lines .= "$key " . implode(' ', $entry) . "\n";
        }
        ftruncate($handle, 0);
        rewind($handle);
        fwrite($handle, $lines);
        fclose($handle);
        return $changed;
    }

    /** True the first time in so many seconds, and never when nothing can be kept: a warning in every request helps nobody. */
    public function first(string $name, int $seconds): bool
    {
        if ($this->read($name)[0] > 0) {
            return false;
        }
        $now = time();
        return ($this->change($name, static fn (array $entry): array => [$entry[0] + 1, $now, 0, $now + $seconds])[0] ?? 0) === 1;
    }

    /** Random bytes that stay the same for this folder, or '' when nothing can be kept. */
    public function secret(): string
    {
        $handle = $this->open($this->dir . DIRECTORY_SEPARATOR . 'secret', 'c+b');
        if ($handle === null) {
            return '';
        }
        flock($handle, LOCK_EX);
        $secret = (string) stream_get_contents($handle);
        if (strlen($secret) !== 32) {
            $secret = random_bytes(32);
            ftruncate($handle, 0);
            rewind($handle);
            $secret = fwrite($handle, $secret) === 32 ? $secret : '';
        }
        fclose($handle);
        return $secret;
    }

    /** @return array{string, string} the file, and the mark of the line in it */
    private function place(string $name): array
    {
        $mark = substr(hash('sha256', "wiqa $name"), 0, 32);
        return [$this->dir . DIRECTORY_SEPARATOR . substr($mark, 0, 2), $mark];
    }

    /** @return array{string, array{int, int, int, int}}|null */
    private static function parse(string $line): ?array
    {
        $parts = explode(' ', $line);
        return count($parts) === 5 ? ["$parts[0]", [(int) $parts[1], (int) $parts[2], (int) $parts[3], (int) $parts[4]]] : null;
    }

    /** @return resource|null */
    private function open(string $file, string $mode): mixed
    {
        if (!is_dir($this->dir)) {
            @mkdir($this->dir, 0700, true);
        }
        $handle = @fopen($file, $mode);
        if ($handle === false) {
            if (!$this->failed) {
                ($this->warn)("wiqa: cannot write in {$this->dir}, so bans and failed logins are not counted. Set stateDir to a folder the app can write to.");
            }
            $this->failed = true;
            return null;
        }
        return $handle;
    }
}
