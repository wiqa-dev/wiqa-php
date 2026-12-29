<?php

declare(strict_types=1);

namespace Wiqa;

use Wiqa\Door\Door;
use Wiqa\Engine\Hosts;
use Wiqa\Guard\CommandGuard;
use Wiqa\Guard\DataGuard;
use Wiqa\Guard\HostGuard;
use Wiqa\Guard\OwnerGuard;
use Wiqa\Guard\PathGuard;
use Wiqa\Guard\SqlGuard;
use Wiqa\Native\Watch;
use Wiqa\Plain\Page;
use Wiqa\Reply\Reply;
use Wiqa\Reply\ReplyCheck;
use Wiqa\State\BansFile;
use Wiqa\State\Counts;
use Wiqa\State\Store;

/** What every framework shares: the settings, the log line, the bans and the refusals. One per app. */
final class Wiqa
{
    private const BLOCK_STATUS = 403;
    private const LONGEST_PATH = 300;

    public readonly Options $options;
    public readonly Store $store;
    public readonly Counts $bans;
    private readonly ?BansFile $bansFile;
    private readonly \Closure $warn;
    /** @var array<string, true> */
    private array $faults = [];

    /**
     * @param array<string, mixed> $options
     * @param (callable(string): mixed)|null $warn where the log lines go: PHP's own error log when none is given
     */
    public function __construct(array $options = [], ?callable $warn = null)
    {
        self::together();
        $this->warn = $warn === null ? static fn (string $line): bool => error_log($line) : \Closure::fromCallable($warn);
        $this->options = Options::from($options, $this->warn);
        $this->store = new Store($this->options->stateDir, $this->say(...));
        $this->bans = new Counts($this->store, 'ban', $this->options->banAfter, $this->options->banMinutes);
        // nothing is written in monitor mode that a later switch to block would enforce
        $this->bansFile = $this->options->bansFile !== null && $this->options->mode === 'block' && $this->options->banAfter > 0
            ? new BansFile($this->options->bansFile, $this->say(...)) : null;
        if ($this->options->nativeCalls) {
            Watch::start();
        }
    }

    /**
     * The classes that every request needs, from one file: PHP loads each again for every request, and thirty files take longer
     * than one. Only where opcache keeps what is read, since else the parts that a page does not need would be read too.
     */
    private static function together(): void
    {
        static $asked = false;
        if (!$asked && PHP_SAPI !== 'cli' && filter_var(ini_get('opcache.enable'), FILTER_VALIDATE_BOOL)) {
            try {
                @include __DIR__ . '/../lib/together.php';
            } catch (\Throwable) {
                // the files in src have the same classes, and are read when one is needed
            }
        }
        $asked = true;
    }

    /**
     * Who makes this request. Call it where the app knows its user. Outside a request it does nothing.
     *
     * @param list<int|string|\Stringable> $also other owners whose records this user may open: a team, a company
     * @param bool $admin may open everything
     */
    public static function setUser(int|string|\Stringable|null $id, array $also = [], bool $admin = false): void
    {
        $visit = Visit::current();
        if ($id !== null && $visit !== null) {
            $visit->owner->set($id, $also, $admin);
            OwnerGuard::noteUser($visit);
        }
    }

    /**
     * Records of this table belong to the user in this column. A statement that names one of them by the id the visitor sent runs
     * only when it is theirs.
     *
     * @param string $table its name, or the class of an Eloquent model
     * @param (callable(array<string, mixed>): bool)|null $sharedIf true for a record everybody may open
     * @param bool $monitor only log what this rule finds, in block mode too
     */
    public static function ownedBy(string $table, string $column = 'user_id', ?callable $sharedIf = null, bool $monitor = false): void
    {
        OwnerGuard::declare($table, $column, $sharedIf === null ? null : \Closure::fromCallable($sharedIf), $monitor);
    }

    /**
     * For an app without a framework: the first line of each page, or of the one file all requests go through. Attacks in the
     * request end here in block mode; calls are judged where the app uses Wiqa\Pdo\Pdo, Wiqa::sql(), command(), file() and url().
     *
     * @param array<string, mixed> $options
     * @param (callable(string): mixed)|null $warn where the log lines go: PHP's own error log when none is given
     */
    public static function protect(array $options = [], ?callable $warn = null): void
    {
        $wiqa = new self($options, $warn);
        Page::open($wiqa);
    }

    /**
     * Did the login this request asked for work? Laravel and Symfony say so by themselves. Without this the status tells, and many
     * apps answer 302 or 200 to both.
     */
    public static function signedIn(bool $worked): void
    {
        $visit = Visit::current();
        if ($visit !== null) {
            $visit->signedIn = $worked;
        }
    }

    /**
     * Judges a statement right before the app runs it, and gives it back: mysqli_query($db, Wiqa::sql($sql)).
     *
     * @param string $server mysql, mariadb, pgsql, sqlite, sqlsrv or oci
     */
    public static function sql(string $sql, string $server = 'mysql'): string
    {
        SqlGuard::check($sql, SqlGuard::dialect($server));
        return $sql;
    }

    /** Judges a path right before the app opens it, and gives it back: file_get_contents(Wiqa::file($path)). */
    public static function file(string $path): string
    {
        PathGuard::check($path);
        return $path;
    }

    /**
     * Judges a command right before the app runs it, and gives it back: exec(Wiqa::command($line)), proc_open(Wiqa::command($argv)...).
     *
     * @template T of string|list<string>
     * @param T $command
     * @return T
     */
    public static function command(string|array $command): string|array
    {
        CommandGuard::check($command);
        return $command;
    }

    /** Judges where an address leads right before the app opens it, and gives it back: file_get_contents(Wiqa::url($url)). */
    public static function url(string $url): string
    {
        HostGuard::checkAddress($url);
        return $url;
    }

    /** Judges a text right before the app makes objects of it, and gives it back: unserialize(Wiqa::data($text)). */
    public static function data(string $data): string
    {
        DataGuard::check($data);
        return $data;
    }

    /**
     * Starts watching a request. When the visit holds an answer, send that instead of asking the app. Call leave() on it when the
     * app has answered. A request the app makes to itself joins the one it runs in: what both sent is the user's.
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
        $visit = $this->harmless('request', fn (): Visit => Visit::start(new Visit($this, $facts()))->enter());
        if ($visit !== null) {
            $this->harmless('door', static fn () => Door::open($visit));
        }
        return $visit;
    }

    /** What to send in place of the app's answer, or null. */
    public function finish(Visit $visit, Reply $reply): ?Answer
    {
        if ($visit->isOutermost()) {
            $this->harmless('reply', static fn () => ReplyCheck::run($visit, $reply));
        }
        if ($visit->answer !== null) {
            return $visit->answer;
        }
        // the app may have caught the refusal and answered 200 or 500
        return $visit->blocked() === null ? null : $this->refusal($visit->blocked(), $visit);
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

    public function banned(int $seconds, Visit $visit): Answer
    {
        return Answer::later(self::BLOCK_STATUS, 'banned_by_wiqa', $this->options->banMessage, $seconds, $visit->reference());
    }

    /** The seconds this address is still banned for. */
    public function bannedFor(?string $ip): int
    {
        if ($ip === null || $this->options->banAfter === 0) {
            return 0;
        }
        return max($this->bans->remaining($ip), min($this->bans->seconds, $this->bansFile?->remaining($ip) ?? 0));
    }

    public function countAttack(Visit $visit): void
    {
        if (!self::isBannable($visit->ip) || !$this->bans->strike($visit->ip)) {
            return;
        }
        $minutes = (string) round($this->bans->seconds / 60);
        $action = $this->options->mode === 'block' ? 'banned' : 'would-ban';
        $this->bansFile?->add($visit->ip, $this->bans->seconds);
        $this->say("wiqa {$this->options->mode} $action ip={$visit->ip} minutes=$minutes ref={$visit->reference()} (after {$this->options->banAfter} attacks)");
        $this->event($action, new Finding('ban', '', $minutes), $visit);
    }

    /** The app's own machine is never banned: behind a proxy that is not set up, it stands for every visitor. */
    public static function isBannable(?string $ip): bool
    {
        return $ip !== null && filter_var($ip, FILTER_VALIDATE_IP) !== false && Hosts::inside($ip) !== 'loopback';
    }

    /** The visitor's address: what the framework says, or the header a proxy writes it in. */
    public function addressOf(Facts $facts): ?string
    {
        if ($this->options->clientIpHeader !== null) {
            // each proxy adds what it saw at the end, so the one to trust is counted from there
            $entries = array_values(array_filter(array_map(trim(...), explode(',', $facts->headers[$this->options->clientIpHeader] ?? ''))));
            $chosen = $entries[count($entries) - min(max(1, $this->options->trustedProxies), count($entries))] ?? '';
            if (filter_var($chosen, FILTER_VALIDATE_IP) !== false) {
                return $chosen;
            }
        }
        return $facts->peer;
    }

    /** An attack by this visitor. */
    public function report(Finding $finding, Visit $visit): void
    {
        $this->tell($visit->blocks() ? 'blocked' : 'seen', $finding, $visit);
    }

    /** Anything else worth a line: a weakness, or what is only watched. */
    public function warnOf(Finding $finding, Visit $visit): void
    {
        $this->tell('warning', $finding, $visit);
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
            if ($error instanceof Blocked || (Visit::current()?->mode() ?? $this->options->mode) !== 'monitor') {
                throw $error;
            }
            $this->fault($place, $error);
            return null;
        }
    }

    /** A log that is full or gone is no reason to break the app, nor to forget why a request was refused. */
    public function say(string $line): void
    {
        try {
            ($this->warn)($line);
        } catch (\Throwable) {
            error_log($line);
        }
    }

    private function tell(string $action, Finding $finding, Visit $visit): void
    {
        // a path may hold anything: a line break in it would forge a line of the log
        $path = (string) preg_replace('/[^\x21-\x7E]/', '?', $this->options->loggedPath->of($visit->facts->path));
        // what is wrong with a whole answer is found at its path, which is hidden there too
        $shown = $finding->location === $visit->facts->path ? new Finding($finding->kind, $path, $finding->detail) : $finding;
        $location = (string) preg_replace('/[\x00-\x20\x7F]/', '?', substr($shown->location, 0, self::LONGEST_PATH));
        $detail = (string) preg_replace('/[\x00-\x20\x7F]/', '?', substr($finding->detail, 0, self::LONGEST_PATH));
        $this->say("wiqa {$visit->mode()} {$finding->kind} $path $location op=$detail ip=" . ($visit->ip ?? '-')
            . " ref={$visit->reference()}" . Messages::explain($shown));
        $this->event($action, $finding, $visit);
        if ($this->options->onFinding !== null) {
            ($this->options->onFinding)($finding, $visit->facts->path);
        }
    }

    /** One line of JSON per event, for the monthly report: php vendor/bin/wiqa report FILE */
    private function event(string $action, Finding $finding, Visit $visit): void
    {
        if ($this->options->eventsFile === null) {
            return;
        }
        $line = json_encode([
            'time' => gmdate('Y-m-d\TH:i:s') . '+00:00', 'action' => $action, 'kind' => $finding->kind, 'detail' => $finding->detail,
            'path' => $this->options->loggedPath->of($visit->facts->path), 'ip' => $visit->ip ?? '-', 'ref' => $visit->reference(),
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        if (@file_put_contents($this->options->eventsFile, "$line\n", FILE_APPEND | LOCK_EX) === false) {
            $this->say("wiqa: cannot write eventsFile {$this->options->eventsFile}");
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
