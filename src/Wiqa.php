<?php

declare(strict_types=1);

namespace Wiqa;

/** What every framework shares: the settings, the log line and the refusal. One per app. */
final class Wiqa
{
    private const BLOCK_STATUS = 403;
    private const LONGEST_PATH = 300;

    public readonly Options $options;
    private readonly \Closure $warn;
    /** @var array<string, true> */
    private array $faults = [];

    /**
     * @param array<string, mixed> $options
     * @param (callable(string): mixed)|null $warn where the log lines go: PHP's own error log when none is given
     */
    public function __construct(array $options = [], ?callable $warn = null)
    {
        $this->warn = $warn === null ? static fn (string $line): bool => error_log($line) : \Closure::fromCallable($warn);
        $this->options = Options::from($options, $this->warn);
    }

    /**
     * Starts watching a request. Call leave() on the visit when the app has answered. A request the app makes to itself joins
     * the one it runs in: what both sent is the user's.
     *
     * @param callable(): Facts $facts
     * @return Visit|null null when Wiqa itself failed in monitor mode: the request goes on, unwatched
     */
    public function begin(callable $facts): ?Visit
    {
        $outer = Visit::running();
        if ($outer !== null) {
            return $this->harmless('request', static function () use ($outer, $facts): Visit {
                $outer->add($facts());
                return $outer->enter();
            });
        }
        Visit::end();
        return $this->harmless('request', fn (): Visit => Visit::start(new Visit($this, $facts()))->enter());
    }

    public function refusal(Finding $finding, Visit $visit): Answer
    {
        return Answer::json(self::BLOCK_STATUS, [
            'detail' => $this->options->blockMessage,
            'error' => 'blocked_by_wiqa',
            'kind' => $finding->kind,
            'reference' => $visit->reference(),
        ]);
    }

    public function report(Finding $finding, Visit $visit): void
    {
        // a path may hold anything: a line break in it would forge a line of the log
        $path = (string) preg_replace('/[^\x21-\x7E]/', '?', substr($visit->facts->path, 0, self::LONGEST_PATH));
        $this->say("wiqa {$this->options->mode} {$finding->kind} $path {$finding->location} op={$finding->detail} ip="
            . ($visit->facts->peer ?? '-') . " ref={$visit->reference()}" . Messages::explain($finding));
        if ($this->options->onFinding !== null) {
            ($this->options->onFinding)($finding, $visit->facts->path);
        }
    }

    /**
     * Runs a step of Wiqa's own. In monitor mode a mistake in it ends as a line in the log, never as an error in the app. In
     * block mode it is thrown, because an attack that breaks a check must not get through.
     *
     * @template T
     * @param callable(): T $step
     * @return T|null
     */
    public function harmless(string $place, callable $step): mixed
    {
        try {
            return $step();
        } catch (\Throwable $error) {
            if ($error instanceof Blocked || $this->options->mode !== 'monitor') {
                throw $error;
            }
            $this->fault($place, $error);
            return null;
        }
    }

    /** A log that is full or gone is no reason to break the app, nor to forget why a request was refused. */
    private function say(string $line): void
    {
        try {
            ($this->warn)($line);
        } catch (\Throwable) {
            error_log($line);
        }
    }

    /** Said once per place. */
    private function fault(string $place, \Throwable $error): void
    {
        if (isset($this->faults[$place])) {
            return;
        }
        $this->faults[$place] = true;
        $this->say("wiqa: an internal error in $place, please report it. In monitor mode the app goes on, unchecked at this place: "
            . $error::class . ' at ' . basename($error->getFile()) . ':' . $error->getLine());
    }
}
