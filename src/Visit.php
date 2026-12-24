<?php

declare(strict_types=1);

namespace Wiqa;

/**
 * One request while the app answers it. The hooks on dangerous calls ask for the current one: outside a request (a queue, a
 * command) there is none, and they do nothing.
 */
final class Visit
{
    private const MOST_PASSED = 1_000;

    private static ?self $current = null;

    private ?Inputs $inputs = null;
    private ?Finding $blocked = null;
    /** @var list<mixed> what came to light since the texts were read */
    private array $more = [];
    private int $depth = 0;
    private ?object $closer = null;
    /** @var array<string, true> */
    private array $reported = [];
    /** @var array<string, mixed> */
    private array $derived = [];
    /** @var array<string, true> */
    private array $passed = [];
    private readonly int $seed;
    private ?string $reference = null;

    public function __construct(private readonly Wiqa $wiqa, public readonly Facts $facts)
    {
        $this->seed = random_int(0, PHP_INT_MAX);
    }

    public static function current(): ?self
    {
        return self::$current;
    }

    /** Runs a part of the app that comes after the answer was made, such as one that is sent piece by piece. */
    public function within(callable $part): mixed
    {
        $before = self::$current;
        self::$current = $this->enter();
        try {
            return $part();
        } finally {
            $this->leave();
            if ($this->closer !== null) {
                self::$current = $before; // the last steps are over already, as in tests: nothing would end it later
            }
        }
    }

    /**
     * The answer is sent, and the app's last steps follow. What this returns ends the visit when it is called after them; it is
     * null for a request inside another one, which ends nothing.
     */
    public static function closing(): ?\Closure
    {
        $visit = self::$current;
        if ($visit === null || $visit->depth > 0) {
            return null;
        }
        $visit->enter();
        $closer = $visit->closer = new \stdClass();
        return static function () use ($closer): void {
            if (self::$current?->closer === $closer) { // the app may keep it and call it in every later request
                self::end();
            }
        };
    }

    public static function start(self $visit): self
    {
        return self::$current = $visit;
    }

    public static function end(): void
    {
        self::$current = null;
    }

    /** The request being answered right now, if there is one: a request the app makes to itself runs inside it. */
    public static function running(): ?self
    {
        return self::$current !== null && self::$current->depth > 0 ? self::$current : null;
    }

    public function enter(): self
    {
        $this->depth++;
        return $this;
    }

    public function leave(): void
    {
        $this->depth--;
    }

    /** More that the user sent: route parameters, or the Facts of a request inside this one. */
    public function add(mixed $sent): void
    {
        $this->more[] = $sent;
        $this->derived = [];
        $this->passed = [];
    }

    public function blocks(): bool
    {
        return $this->wiqa->options->mode === 'block';
    }

    public function inputs(): Inputs
    {
        $this->inputs ??= Inputs::of($this->facts);
        [$more, $this->more] = [$this->more, []];
        foreach ($more as $sent) {
            $this->inputs->add($sent);
        }
        // asked every time: what comes after a refusal the app caught must not be judged by half of the request
        if ($this->inputs->overflow() !== '') {
            $this->handle(new Finding('oversized-input', 'request', $this->inputs->overflow()));
        }
        return $this->inputs;
    }

    /**
     * The user's texts as one check needs them, worked out once per request.
     *
     * @template T
     * @param callable(list<string>): T $build
     * @return T
     */
    public function derived(string $name, callable $build): mixed
    {
        $inputs = $this->inputs();
        return $this->derived[$name] ??= $build($inputs->strings());
    }

    /** Was this very text judged in this request and let through? Apps run the same statement in a loop. */
    public function passed(string $text): bool
    {
        return isset($this->passed[$this->mark($text)]);
    }

    public function pass(string $text): void
    {
        if (count($this->passed) < self::MOST_PASSED) {
            $this->passed[$this->mark($text)] = true;
        }
    }

    /** The first finding that stopped a call, or null. */
    public function blocked(): ?Finding
    {
        return $this->blocked;
    }

    /** What the visitor sees and the log line holds, so that support finds the exact event. */
    public function reference(): string
    {
        return $this->reference ??= bin2hex(random_bytes(4));
    }

    /** Reports a finding once per request, and stops the call that made it in block mode. */
    public function handle(Finding $finding): void
    {
        if ($this->blocks()) {
            $this->blocked ??= $finding;
        }
        if (!isset($this->reported[$finding->key()])) {
            $this->reported[$finding->key()] = true;
            $this->wiqa->report($finding, $this);
        }
        if ($this->blocks()) {
            throw new Blocked($finding);
        }
    }

    /**
     * Runs a check. In monitor mode a mistake of Wiqa's own ends as a line in the log, never as an error in the app. In
     * block mode it is thrown, because an attack that breaks a check must not get through.
     *
     * @param callable(self): void $check
     */
    public static function judge(string $place, callable $check): void
    {
        $visit = self::$current;
        if ($visit !== null) {
            $visit->wiqa->harmless($place, static fn () => $check($visit));
        }
    }

    /** Short, and different in every request, so that nobody can prepare two texts with the same mark. */
    private function mark(string $text): string
    {
        return hash('xxh128', $text, true, ['seed' => $this->seed]);
    }
}
