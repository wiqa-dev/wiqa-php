<?php

declare(strict_types=1);

namespace Wiqa\Report;

/** What happened in one month, counted from the file that the eventsFile option names. */
final class Summary
{
    /** What the app itself does wrong, which is no attack. */
    private const WEAKNESSES = ['error-leak', 'misconfig', 'weak-password-hash', 'jwt-misuse'];
    private const DAY = 10;

    public int $attacks = 0;
    public int $blocked = 0;
    public int $bans = 0;
    /** @var array<string, true> */
    public array $attackers = [];
    /** @var array<string, int> */
    public array $kinds = [];
    /** @var array<string, int> */
    public array $paths = [];
    /** @var array<string, int> */
    public array $days = [];
    /** @var array<string, int> */
    public array $weaknesses = [];

    public function __construct(public readonly string $month)
    {
    }

    /** Lines that are no events are skipped: the file may have been cut in the middle of one. */
    public static function of(string $file, string $month): self
    {
        $lines = fopen($file, 'rb');
        if ($lines === false) {
            throw new \RuntimeException("cannot read $file");
        }
        $summary = new self($month);
        while (($line = fgets($lines)) !== false) {
            $event = json_decode($line, true);
            if (is_array($event) && is_string($event['time'] ?? null) && str_starts_with($event['time'], $month)) {
                $summary->add($event);
            }
        }
        fclose($lines);
        return $summary;
    }

    /** @param array<string, mixed> $event */
    private function add(array $event): void
    {
        $text = static fn (string $name, string $none = ''): string => is_scalar($event[$name] ?? null) ? (string) $event[$name] : $none;
        [$kind, $action] = [$text('kind'), $text('action')];
        if ($kind === 'ban') {
            $this->bans += $action === 'banned' ? 1 : 0;
            return;
        }
        if (in_array($kind, self::WEAKNESSES, true)) {
            $this->weaknesses[$kind] = ($this->weaknesses[$kind] ?? 0) + 1;
            return;
        }
        $this->attacks++;
        $this->blocked += $action === 'blocked' || $text('detail') === 'login-locked' ? 1 : 0;
        $path = $text('path', '-');
        $day = substr($event['time'], 0, self::DAY);
        $this->kinds[$kind] = ($this->kinds[$kind] ?? 0) + 1;
        $this->paths[$path] = ($this->paths[$path] ?? 0) + 1;
        $this->days[$day] = ($this->days[$day] ?? 0) + 1;
        if ($text('ip', '-') !== '-') {
            $this->attackers[$text('ip')] = true;
        }
    }
}
