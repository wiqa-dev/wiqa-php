<?php

declare(strict_types=1);

namespace Wiqa;

/**
 * One request while the app answers it. The hooks on dangerous calls ask for the current one: outside a request (a queue, a
 * command) there is none, and they do nothing.
 */
final class Visit
{
    public const FOR_GOOD = -1;
    private const MOST_PASSED = 1_000;

    private static ?self $current = null;

    public readonly ReadBack $stored;
    public readonly Owner $owner;
    /** What Wiqa answers before the app is asked: a refusal, a ban. */
    public ?Answer $answer = null;
    /** @var bool|null what the framework said of a login in this request, whatever the status is */
    public ?bool $signedIn = null;
    /** Did the app connect to a host the user named? */
    public bool $calledOut = false;
    /** @var string|null the statement whose values were judged just now, before the database's own class sees it */
    public ?string $announced = null;
    /** The visitor's address, as the settings say to read it. */
    public readonly ?string $ip;
    /** @var list<string>|null the checks that only log on this path, null when all do */
    private readonly ?array $spared;

    private ?Inputs $inputs = null;
    private ?Glance $glance = null;
    private ?Finding $blocked = null;
    private bool $attacked = false;
    /** @var list<Facts> of this request and those inside it */
    private array $sent;
    /** @var list<mixed> what came to light since the texts were read */
    private array $more = [];
    /** @var list<mixed> all of that */
    private array $added = [];
    private int $depth = 0;
    private ?object $closer = null;
    /** @var array<string, true> */
    private array $reported = [];
    /** @var array<string, mixed> */
    private array $derived = [];
    /** @var array<string, int> */
    private array $passed = [];
    /** @var array{string, string, int}|null the statement that passed last, its dialect and by how much: apps run one in a loop */
    private ?array $last = null;
    private readonly int $seed;
    private ?string $reference = null;

    public function __construct(public readonly Wiqa $wiqa, public readonly Facts $facts)
    {
        $this->seed = random_int(0, PHP_INT_MAX);
        $this->stored = new ReadBack();
        $this->owner = new Owner();
        $this->sent = [$facts];
        $this->ip = $wiqa->addressOf($facts);
        $this->spared = $wiqa->options->paths->spared($facts->path);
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

    /** Is this the request itself, not one that the app made to itself inside it? */
    public function isOutermost(): bool
    {
        return $this->depth <= 1;
    }

    /** More that the user sent: route parameters, or the Facts of a request inside this one. */
    public function add(mixed $sent): void
    {
        $this->more[] = $this->added[] = $sent;
        if ($sent instanceof Facts) {
            $this->sent[] = $sent;
        }
        $this->derived = [];
        $this->passed = [];
        $this->last = null;
        $this->glance = null;
    }

    /** @return list<Facts> */
    public function sent(): array
    {
        return $this->sent;
    }

    public function blocks(): bool
    {
        return $this->mode() === 'block';
    }

    /** The mode of the app, or 'monitor' on a path that is only watched. */
    public function mode(): string
    {
        return $this->isWatched() ? 'monitor' : $this->wiqa->options->mode;
    }

    /** Is this a path that is declared to be only watched? An attack on it bans nobody. */
    public function isWatched(): bool
    {
        return $this->spared === null;
    }

    /** Does this check only log on this path? */
    public function spares(string $kind): bool
    {
        return $this->spared !== null && in_array($kind, $this->spared, true);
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

    /** Could anything the user sent change this statement? False is certain, and spares making the inputs(). */
    public function mayChange(string $sql): bool
    {
        if ($this->glance === null) {
            $this->glance = new Glance();
            $this->glance->add($this->facts);
            foreach ($this->added as $sent) {
                $this->glance->add($sent);
            }
        }
        return $this->glance->mayChange($sql);
    }

    /**
     * The user's texts as one check needs them, worked out once per request.
     *
     * @template T
     * @param callable(list<string>, Inputs): T $build
     * @return T
     */
    public function derived(string $name, callable $build): mixed
    {
        $inputs = $this->inputs();
        return $this->derived[$name] ??= $build($inputs->strings(), $inputs);
    }

    /**
     * What a check makes of the request itself, not of the texts in it, worked out once.
     *
     * @template T
     * @param callable(): T $build
     * @return T
     */
    public function once(string $name, callable $build): mixed
    {
        return $this->derived[$name] ??= $build();
    }

    /**
     * What was read back from the database, without what the user sent in this request too: that is judged as theirs.
     *
     * @param list<string> $texts from $this->stored
     * @return list<string>
     */
    public function notSent(array $texts): array
    {
        if ($texts === []) {
            return [];
        }
        $own = $this->derived('own', static fn (array $texts): array => array_fill_keys($texts, true));
        return array_values(array_filter($texts, static fn (string $text): bool => !isset($own[trim($text)])));
    }

    /** Runs what Wiqa itself asks the app's database: nobody judges that, and its answer is nothing the app read. */
    public static function quietly(callable $step): mixed
    {
        [$visit, self::$current] = [self::$current, null];
        try {
            return $step();
        } finally {
            self::$current = $visit;
        }
    }

    /**
     * Was this very text judged in this request and let through? Apps run the same statement in a loop. The answer is how much of
     * what was read back from the database it was judged by, or null.
     */
    public function passed(string $text): ?int
    {
        return $this->passed[$this->mark($text)] ?? null;
    }

    /** @param int $by how much of it, or FOR_GOOD when nothing that is read back can change the answer */
    public function pass(string $text, int $by): void
    {
        $mark = $this->mark($text);
        if (count($this->passed) < self::MOST_PASSED || isset($this->passed[$mark])) {
            $this->passed[$mark] = $by;
        }
    }

    /** Is this the very statement that passed a moment ago, with nothing read back since that could change the answer? */
    public function isAgain(string $sql, string $dialect): bool
    {
        return $this->last !== null && $this->last[0] === $sql && $this->last[1] === $dialect && ($this->last[2] === self::FOR_GOOD || $this->last[2] === $this->stored->count());
    }

    public function passStatement(string $sql, string $dialect, int $by): void
    {
        $this->last = [$sql, $dialect, $by];
        $this->pass("$dialect $sql", $by);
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

    /**
     * Reports an attack once per request, and stops the call that made it in block mode.
     *
     * @return bool true when this path is spared this check: what the other checks find must still be asked
     */
    public function handle(Finding $finding): bool
    {
        if ($this->spares($finding->kind)) {
            $this->note($finding);
            return true;
        }
        if ($this->blocks()) {
            $this->blocked ??= $finding;
        }
        if ($this->isNew($finding)) {
            $this->wiqa->report($finding, $this);
            if (!$this->attacked && !$this->isWatched()) {
                $this->attacked = true;
                $this->wiqa->countAttack($this);
            }
        }
        if ($this->blocks()) {
            throw new Blocked($finding);
        }
        return false;
    }

    /** The same for what is not thrown at anybody, since the answer is made already or not begun yet. */
    public function collect(Finding $finding): void
    {
        try {
            $this->handle($finding);
        } catch (Blocked) {
            // blocked() tells
        }
    }

    /** Logs what is no attack by this visitor, or only to be watched. Never stops anything. */
    public function note(Finding $finding): void
    {
        if ($this->isNew($finding)) {
            $this->wiqa->warnOf($finding, $this);
        }
    }

    /** Logs a weakness of the app's own, which every request would show: once a day. */
    public function notice(Finding $finding): void
    {
        if ($this->isNew($finding) && $this->wiqa->store->first('notice ' . $finding->key(), 86_400)) {
            $this->wiqa->warnOf($finding, $this);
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

    private function isNew(Finding $finding): bool
    {
        if (isset($this->reported[$finding->key()])) {
            return false;
        }
        return $this->reported[$finding->key()] = true;
    }

    /** Short, and different in every request, so that nobody can prepare two texts with the same mark. */
    private function mark(string $text): string
    {
        return hash('xxh128', $text, true, ['seed' => $this->seed]);
    }
}
