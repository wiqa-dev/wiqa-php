<?php

declare(strict_types=1);

// Made by tools/together.php from the files in src. Change those.

namespace Wiqa;

use Wiqa\Door\CrossSite;
use Wiqa\Door\HtmlFields;
use Wiqa\Guard\HostGuard;

if (!\class_exists('Wiqa\Options', false)) {
/** The settings, checked once at start. Their names and meaning are those of the Node and Python versions. */
final readonly class Options
{
    /** The parameters of the constructor. Asking PHP for them would cost every request more than all the settings do. */
    private const NAMES = ['mode', 'blockMessage', 'onFinding', 'banAfter', 'banMinutes', 'banMessage', 'clientIpHeader', 'trustedProxies', 'eventsFile', 'bansFile',
        'loginLimit', 'loginMinutes', 'hideErrors', 'crossSite', 'trustedOrigins', 'redirectHosts', 'massAssignment', 'internalHosts', 'htmlFields', 'paths',
        'nativeCalls', 'stateDir', 'hidePaths'];
    public const MODES = ['monitor', 'block'];
    public const CROSS_SITE = ['off', 'log', 'block'];
    public const MASS_ASSIGNMENT = ['log', 'block', 'off'];
    private const BLOCK_MESSAGE = 'تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons.';
    private const BAN_MESSAGE = 'تم إيقاف طلباتك مؤقتًا بسبب محاولات مريبة متكررة. حاول تاني بعد {minutes} دقيقة. / '
        . 'Your requests are paused after repeated suspicious attempts. Try again in {minutes} minutes.';

    /** @var list<string> hosts of other sites that may send forms here */
    public array $trustedOrigins;
    /** @var list<string> hosts of other sites the app may send visitors to */
    public array $redirectHosts;
    /** @var array<string, true> internal services users may name, as 'host:port' */
    public array $internalHosts;
    public HtmlFields $htmlFields;
    public Paths $paths;
    public LoggedPath $loggedPath;
    public ?string $clientIpHeader;
    public string $stateDir;

    /**
     * @param list<string> $trustedOrigins
     * @param list<string> $redirectHosts
     * @param list<string> $internalHosts
     * @param array<string, list<string>> $htmlFields
     * @param array<string, string|list<string>> $paths
     * @param list<string> $hidePaths
     */
    public function __construct(
        public string $mode = 'monitor',
        public string $blockMessage = self::BLOCK_MESSAGE,
        public ?\Closure $onFinding = null,
        public int $banAfter = 0,
        public float $banMinutes = 15,
        public string $banMessage = self::BAN_MESSAGE,
        ?string $clientIpHeader = null,
        public int $trustedProxies = 1,
        public ?string $eventsFile = null,
        public ?string $bansFile = null,
        public int $loginLimit = 0,
        public float $loginMinutes = 15,
        public bool $hideErrors = true,
        public string $crossSite = 'log',
        array $trustedOrigins = [],
        array $redirectHosts = [],
        public string $massAssignment = 'log',
        array $internalHosts = [],
        array $htmlFields = [],
        array $paths = [],
        public bool $nativeCalls = true,
        ?string $stateDir = null,
        array $hidePaths = [],
    ) {
        self::oneOf('mode', $mode, self::MODES);
        self::oneOf('crossSite', $crossSite, self::CROSS_SITE);
        self::oneOf('massAssignment', $massAssignment, self::MASS_ASSIGNMENT);
        $this->trustedOrigins = $trustedOrigins === [] ? [] : CrossSite::hosts($trustedOrigins);
        $this->redirectHosts = $redirectHosts === [] ? [] : array_values(array_filter(array_map(static fn (string $host): string => strtolower(trim($host)), $redirectHosts)));
        $this->internalHosts = $internalHosts === [] ? [] : HostGuard::declared($internalHosts);
        $this->htmlFields = new HtmlFields($htmlFields);
        $this->paths = new Paths($paths);
        $this->loggedPath = new LoggedPath($hidePaths);
        $this->clientIpHeader = $clientIpHeader === null || $clientIpHeader === '' ? null : strtolower($clientIpHeader);
        $this->stateDir = $stateDir ?? sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wiqa-' . substr(hash('sha256', \dirname(__DIR__) . \DIRECTORY_SEPARATOR . 'src'), 0, 16);
    }

    /**
     * @param array<string, mixed> $options null keeps a default
     * @param callable(string): mixed $warn told about a name that does nothing, which would leave its protection off
     */
    public static function from(array $options, callable $warn): self
    {
        $known = [];
        foreach ($options as $name => $value) {
            if (!in_array($name, self::NAMES, true)) {
                $warn("wiqa: there is no option '$name', so it does nothing." . self::meant((string) $name));
            } elseif ($value !== null) {
                $known[$name] = $name === 'onFinding' ? \Closure::fromCallable($value) : self::typed($name, $value);
            }
        }
        return new self(...$known);
    }

    /** Settings that come from the environment are texts: '5' is a number and 'false' is no. */
    private static function typed(string $name, mixed $value): mixed
    {
        return match ($name) {
            'banAfter', 'trustedProxies', 'loginLimit' => self::number($name, $value, FILTER_VALIDATE_INT),
            'banMinutes', 'loginMinutes' => self::number($name, $value, FILTER_VALIDATE_FLOAT),
            'hideErrors', 'nativeCalls' => filter_var($value, FILTER_VALIDATE_BOOL),
            default => $value,
        };
    }

    private static function number(string $name, mixed $value, int $filter): int|float
    {
        $number = filter_var($value, $filter);
        if ($number === false || $number < 0) {
            throw new \InvalidArgumentException("$name must be a number, got " . json_encode($value));
        }
        return $number;
    }

    /** @param list<string> $allowed */
    private static function oneOf(string $name, string $value, array $allowed): void
    {
        if (!in_array($value, $allowed, true)) {
            throw new \InvalidArgumentException("$name must be one of " . implode(', ', $allowed) . ", got '$value'");
        }
    }

    private static function meant(string $name): string
    {
        $letters = static fn (string $text): string => (string) preg_replace('/[^a-z]/', '', strtolower($text));
        foreach (self::NAMES as $known) {
            if ($letters($known) === $letters($name)) {
                return " Did you mean '$known'?";
            }
        }
        return $letters($name) === 'user' ? ' Call Wiqa::setUser($id) where the app signs the user in.' : '';
    }
}
}

namespace Wiqa\Door;

use Wiqa\Finding;

if (!\class_exists('Wiqa\Door\HtmlFields', false)) {
/** Fields where people are meant to write HTML: ['/admin/posts' => ['content'], '/posts/*' => ['blocks.html']]. */
final readonly class HtmlFields
{
    /** @var list<array{list<string>, list<string>}> */
    private array $rules;

    /** @param array<mixed> $fields "*" stands for one part of the path */
    public function __construct(array $fields)
    {
        $rules = [];
        foreach ($fields as $route => $names) {
            if (!is_string($route) || !str_starts_with($route, '/') || !is_array($names)) {
                throw new \InvalidArgumentException("htmlFields looks like ['/admin/posts' => ['content']]");
            }
            $rules[] = [self::parts($route), array_values($names)];
        }
        $this->rules = $rules;
    }

    public function allow(string $path, Finding $finding): bool
    {
        if ($this->rules === [] || $finding->kind !== 'xss' || !str_starts_with($finding->location, 'body.')) {
            return false;
        }
        // blocks[2].html, blocks[2][html] and blocks.html name the same field
        $field = preg_replace(['/\[\d*\]/', '/\[([^\[\]]+)\]/', '/\.\d+(?=\.|$)/'], ['', '.$1', ''], substr($finding->location, strlen('body.')));
        $parts = self::parts($path);
        foreach ($this->rules as [$route, $names]) {
            if (in_array($field, $names, true) && self::fits($route, $parts)) {
                return true;
            }
        }
        return false;
    }

    /** @return list<string> */
    private static function parts(string $path): array
    {
        return explode('/', rtrim($path, '/'));
    }

    /**
     * @param list<string> $route
     * @param list<string> $parts
     */
    private static function fits(array $route, array $parts): bool
    {
        if (count($route) !== count($parts)) {
            return false;
        }
        foreach ($route as $i => $part) {
            if ($part === '*' ? $parts[$i] === '' : $part !== $parts[$i]) {
                return false;
            }
        }
        return true;
    }
}
}

namespace Wiqa;

if (!\class_exists('Wiqa\Paths', false)) {
/**
 * Paths where everything, or only the named checks, is logged and refuses nothing:
 * ['/webhooks/github' => 'monitor', '/admin/posts/*' => ['xss']]. "*" stands for one part of the path. A path written in any other
 * way than it is declared is not the declared one.
 */
final readonly class Paths
{
    /** The checks that refuse a request, so that a path can be spared them. The others only ever log. */
    public const REFUSING = ['brute-force', 'command-injection', 'cross-site-request', 'error-leak', 'idor', 'js-injection', 'malicious-upload',
        'mass-assignment', 'nosql-injection', 'nosql-operator', 'open-redirect', 'oversized-input', 'path-traversal', 'regex-dos',
        'second-order-injection', 'sql-injection', 'ssrf', 'template-injection', 'unsafe-deserialization', 'xml-external-entity', 'xss'];
    /** What a browser leaves as it is in a path and rawurlencode() does not. */
    private const LEFT_ALONE = ['%21' => '!', '%27' => "'", '%28' => '(', '%29' => ')', '%2A' => '*'];

    /** @var list<array{list<string>, list<string>|null}> the parts of a path, and the checks it is spared: null for all */
    private array $rules;

    /** @param array<mixed> $paths */
    public function __construct(array $paths)
    {
        $rules = [];
        foreach ($paths as $path => $what) {
            if (!is_string($path) || !str_starts_with($path, '/') || !($what === 'monitor' || (is_array($what) && $what !== []))) {
                throw new \InvalidArgumentException("paths looks like ['/webhooks/github' => 'monitor', '/admin/posts/*' => ['xss']], got " . json_encode([$path => $what]));
            }
            foreach (is_array($what) ? $what : [] as $kind) {
                if (!in_array($kind, self::REFUSING, true)) {
                    throw new \InvalidArgumentException('paths: there is no check ' . json_encode($kind) . ' to turn off. The checks are ' . implode(', ', self::REFUSING));
                }
            }
            $rules[] = [self::parts($path), is_array($what) ? array_values($what) : null];
        }
        $this->rules = $rules;
    }

    /** @return list<string>|null the checks that only log on this path, or null when all of them do */
    public function spared(string $path): ?array
    {
        $spared = [];
        $given = $this->rules === [] ? [] : self::parts($path);
        foreach ($this->rules as [$parts, $kinds]) {
            if (!self::fits($parts, $given)) {
                continue;
            }
            if ($kinds === null) {
                return null;
            }
            array_push($spared, ...$kinds);
        }
        return $spared;
    }

    /** @return list<string> */
    private static function parts(string $path): array
    {
        return explode('/', strlen($path) > 1 && $path[-1] === '/' ? substr($path, 0, -1) : $path);
    }

    /**
     * @param list<string> $declared
     * @param list<string> $given
     */
    private static function fits(array $declared, array $given): bool
    {
        if (count($declared) !== count($given)) {
            return false;
        }
        foreach ($declared as $i => $part) {
            if ($part === '*' ? !self::isOnePart($given[$i]) : $part !== $given[$i] && self::encoded($part) !== $given[$i]) {
                return false;
            }
        }
        return true;
    }

    /** "/منتجات" arrives percent-encoded. ASCII that arrives so was written in another way than declared. */
    private static function encoded(string $part): string
    {
        return preg_match('/[\x80-\xFF]/', $part) === 1 ? strtr(rawurlencode($part), self::LEFT_ALONE) : $part;
    }

    /** Nothing a server or a proxy could read as more than one part, or as none. */
    private static function isOnePart(string $part): bool
    {
        $text = rawurldecode($part);
        return $text !== '' && $text !== '.' && $text !== '..' && preg_match('~^[^/\\\\%;?#\x00-\x1F]+$~Du', $text) === 1;
    }
}
}

namespace Wiqa;

if (!\class_exists('Wiqa\LoggedPath', false)) {
/**
 * The path as it is logged. A link that resets a password or accepts an invitation carries its secret in the path, and a log
 * is read by more people than the link was sent to. What follows such a word becomes ***, and so does a part that looks
 * random. Numbers, names and slugs stay. The checks and onFinding still get the real path. The same rules as in Node and Python.
 */
final class LoggedPath
{
    private const HIDDEN = '***';
    private const LONGEST_READ = 1000;
    private const LONGEST_LOGGED = 300;
    private const BEFORE_A_SECRET = '/(?:^|[-_.])(?:resets?|tokens?|verify|verification|confirm|confirmation|activate|activation|invite|invites|invitations?'
        . '|magic[-_]?link|unsubscribe|recover|recovery|secrets?|otp|api[-_]?keys?|sessions?)(?:$|[-_.])/iD';
    private const UUID = '/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/i';
    private const RUNS = '/[A-Za-z0-9]{6,}/';
    private const TURNS = '/[A-Za-z]+|[0-9]+/';
    /** A secret in one piece, or the shortest written with - and _ in between. */
    private const LONG = 16;

    /** @var list<list<string>> */
    private array $rules;

    /** @param array<mixed> $hidePaths ['/share/*']: what stands in the place of * is hidden too */
    public function __construct(array $hidePaths)
    {
        $this->rules = array_map(static function (mixed $rule): array {
            if (!is_string($rule) || !str_starts_with($rule, '/')) {
                throw new \InvalidArgumentException("hidePaths looks like ['/share/*']");
            }
            return explode('/', $rule);
        }, array_values($hidePaths));
    }

    public function of(string $path): string
    {
        $parts = explode('/', substr($path, 0, self::LONGEST_READ));
        $named = $this->named($parts);
        $after = false;
        $shown = [];
        foreach ($parts as $i => $part) {
            $word = preg_match(self::BEFORE_A_SECRET, (string) preg_replace('/([a-z])([A-Z])/', '$1-$2', $part)) === 1;
            $hide = $part !== '' && (isset($named[$i]) || self::looksRandom($part) || ($after && !$word));
            $after = $after || $word;
            $shown[] = $hide ? self::HIDDEN : $part;
        }
        return substr(implode('/', $shown), 0, self::LONGEST_LOGGED);
    }

    /**
     * @param list<string> $parts
     * @return array<int, true> the places of * in the rules for this path
     */
    private function named(array $parts): array
    {
        $places = [];
        foreach ($this->rules as $rule) {
            $stars = array_fill_keys(array_keys($rule, '*', true), true);
            if (count($rule) === count($parts) && array_diff_key($rule, $stars) === array_diff_key($parts, $stars)) {
                $places += $stars;
            }
        }
        return $places;
    }

    private static function looksRandom(string $part): bool
    {
        $text = (string) preg_replace('/%[0-9A-Fa-f]{2}|[\xC0-\xFF][\x80-\xBF]*/', '-', $part); // a letter of another alphabet
        if (preg_match(self::UUID, $text) === 1) {
            return true;
        }
        preg_match_all(self::RUNS, $text, $runs);
        foreach ($runs[0] as $run) {
            $turns = (int) preg_match_all(self::TURNS, $run); // letters and numbers take turns more often than in "iphone15pro"
            if ($turns > 1 && (strlen($run) >= self::LONG || ($turns > 3 && strlen($text) >= self::LONG))) {
                return true;
            }
        }
        return false;
    }
}
}

namespace Wiqa\State;

if (!\class_exists('Wiqa\State\Store', false)) {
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
}

namespace Wiqa\State;

if (!\class_exists('Wiqa\State\Counts', false)) {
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
}

namespace Wiqa\Native;

use Composer\Autoload\ClassLoader;

if (!\class_exists('Wiqa\Native\Watch', false)) {
/**
 * A library cannot replace PHP's own functions, but code in a namespace that calls exec() asks for App\Some\exec() first. So
 * right before composer loads a class of the app that calls one of them, that name is given a function that judges the call
 * and passes it on. Nothing is rewritten, and code that calls none of them stays as it is.
 *
 * Not reached: \exec(), use function exec, code without a namespace, and files that composer does not load as a class.
 */
final class Watch
{
    private static bool $started = false;
    /** Any of the names, before the file is read word by word. */
    private static string $pattern = '';
    private static string $declared = '';
    /** @var array<string, array<string, true>> by folder: the functions that its files declare or need called directly */
    private static array $kept = [];

    public static function start(): void
    {
        if (self::$started || !class_exists(ClassLoader::class, false)) {
            return;
        }
        self::$started = true;
        $names = implode('|', array_keys(Calls::JUDGED));
        self::$pattern = '/(?<![\w\\\\>:$])(?:' . $names . ')\s*+\(/i';
        self::$declared = '/\bfunction\s++(?:&\s*+)?(?:' . $names . ')\s*+\(/i';
        spl_autoload_register(self::before(...), true, true);
    }

    private static function before(string $class): void
    {
        if (str_starts_with($class, 'Wiqa\\') && !str_starts_with($class, 'Wiqa\\Tests\\')) {
            return; // one of our own
        }
        foreach (ClassLoader::getRegisteredLoaders() as $vendor => $loader) {
            $file = $loader->findFile($class);
            if ($file === false) {
                continue;
            }
            $real = realpath($file);
            if ($real !== false && !str_starts_with($real, realpath($vendor) . DIRECTORY_SEPARATOR) && !str_starts_with($real, dirname(\dirname(__DIR__) . \DIRECTORY_SEPARATOR . 'src' . \DIRECTORY_SEPARATOR . 'Native') . DIRECTORY_SEPARATOR)) {
                self::prepare((string) @file_get_contents($real), dirname($real));
            }
            return;
        }
    }

    /** Gives each namespace of this code the functions that it calls. */
    public static function prepare(string $code, string $folder): void
    {
        if (preg_match(self::$pattern, $code) !== 1) {
            return;
        }
        foreach (self::calls($code) as [$namespace, $function]) {
            if (function_exists($function) && !function_exists("$namespace\\$function") && !isset(self::keptBy($folder, $namespace)[$function])) {
                eval(self::code($namespace, $function));
            }
        }
    }

    /**
     * The names that stay PHP's or the app's own for the classes of a folder. The app may declare such a function itself, in
     * a file that it reads later: a second one would end the request. And PHP leaves $http_response_header where its own
     * function is called, so code that reads it has to call that one directly.
     *
     * @return array<string, true>
     */
    private static function keptBy(string $folder, string $namespace): array
    {
        $kept = [];
        // functions of App\Shop stand in the folder of its classes, or in one above it that is still a part of the app
        for ($up = substr_count($namespace, '\\') + 1; $up >= 0 && basename($folder) !== 'vendor'; $up--) {
            $kept += self::$kept[$folder] ??= self::keptIn($folder);
            if (is_file("$folder/composer.json") || dirname($folder) === $folder) {
                break;
            }
            $folder = dirname($folder);
        }
        return $kept;
    }

    /** @return array<string, true> */
    private static function keptIn(string $folder): array
    {
        $kept = [];
        foreach (glob(addcslashes($folder, '[]*?') . '/*.php') ?: [] as $file) {
            $code = (string) @file_get_contents($file);
            $reads = str_contains($code, '$http_response_header');
            if (!$reads && preg_match(self::$declared, $code) !== 1) {
                continue;
            }
            [$tokens, $class, $depth] = [self::tokens($code), null, 0]; // the depth at which the class around it began
            foreach ($tokens as $i => $token) {
                if ($token->is(T_VARIABLE) && $token->text === '$http_response_header') {
                    $kept += array_fill_keys(Calls::TELLS_HEADERS, true);
                } elseif ($token->is([T_CLASS, T_TRAIT, T_INTERFACE, T_ENUM]) && !($tokens[$i - 1] ?? null)?->is(T_DOUBLE_COLON)) {
                    $class ??= $depth;
                } elseif ($token->is(['{', T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES])) {
                    $depth++;
                } elseif ($token->text === '}') {
                    $class = --$depth === $class ? null : $class;
                } elseif ($class === null && $token->is(T_FUNCTION)) {
                    $name = $tokens[$i + 1] ?? null;
                    $name = $name?->text === '&' ? $tokens[$i + 2] ?? null : $name;
                    $kept[strtolower($name->text ?? '')] = true;
                }
            }
        }
        return $kept;
    }

    /** @return list<\PhpToken> without blanks and comments */
    private static function tokens(string $code): array
    {
        return array_values(array_filter(\PhpToken::tokenize($code), static fn (\PhpToken $one): bool => !$one->isIgnorable()));
    }

    /** @return iterable<array{string, string}> the namespace and the name of each call that asks its namespace first */
    private static function calls(string $code): iterable
    {
        [$namespace, $before, $named] = ['', null, false];
        $tokens = self::tokens($code);
        foreach ($tokens as $i => $token) {
            if ($named) {
                $namespace = $token->is([T_STRING, T_NAME_QUALIFIED]) ? $token->text : ($token->is(T_NS_SEPARATOR) ? $namespace : '');
                $named = false;
            } elseif ($token->is(T_NAMESPACE)) {
                $named = true;
            } elseif ($namespace !== '' && $token->is(T_STRING) && ($tokens[$i + 1] ?? null)?->text === '('
                && !($before?->is([T_FUNCTION, T_NEW, T_OBJECT_OPERATOR, T_NULLSAFE_OBJECT_OPERATOR, T_DOUBLE_COLON]) ?? false)
                && isset(Calls::JUDGED[$name = strtolower($token->text)])) {
                yield [$namespace, $name];
            }
            $before = $token;
        }
    }

    /** Takes what PHP's own function takes, under the same names, and by reference where that does. */
    private static function code(string $namespace, string $function): string
    {
        $places = (new \ReflectionFunction($function))->getParameters();
        $calls = '\\' . Calls::class . "::judge('$function', ";
        if (array_filter($places, static fn (\ReflectionParameter $one): bool => $one->isPassedByReference()) === []) {
            return "namespace $namespace; function $function(...\$given) { $calls\$given); return \\$function(...\$given); }";
        }
        $names = implode(', ', array_map(static fn (\ReflectionParameter $one): string => '$' . $one->getName(), $places));
        $takes = implode(', ', array_map(static fn (\ReflectionParameter $one): string => ($one->isPassedByReference() ? '&' : '')
            . '$' . $one->getName() . ($one->isOptional() ? ' = ' . var_export($one->getDefaultValue(), true) : ''), $places));
        return "namespace $namespace; function $function($takes) { {$calls}[$names]); return \\$function($names); }";
    }
}
}

namespace Wiqa\Native;

use Wiqa\Guard\CommandGuard;
use Wiqa\Guard\DataGuard;
use Wiqa\Guard\HostGuard;
use Wiqa\Guard\PathGuard;
use Wiqa\Guard\SqlGuard;
use Wiqa\Guard\WeaknessGuard;

if (!\class_exists('Wiqa\Native\Calls', false)) {
/** PHP's own functions that act on what they are given, and what each of their arguments has to be judged as. */
final class Calls
{
    /** They leave the headers of an answer in $http_response_header. */
    public const TELLS_HEADERS = ['fopen', 'file', 'file_get_contents', 'readfile', 'copy', 'file_put_contents'];
    private const COMMAND = 'command';
    /** A file, or an address where PHP opens one as a file. */
    private const FILE = 'file';
    private const HOST = 'host';
    private const MYSQL = 'mysql';
    private const PGSQL = 'pgsql';
    /** The number and the value of an option of curl. */
    private const OPTION = 'option';
    private const OPTIONS = 'options';
    /** What unserialize() makes objects of. */
    private const DATA = 'data';
    /** What is hashed, or signed with a key. */
    private const HASHED = 'hashed';
    private const SIGNED = 'signed';

    /** What to judge, by the place of the argument. */
    public const JUDGED = [
        'exec' => [self::COMMAND], 'shell_exec' => [self::COMMAND], 'system' => [self::COMMAND], 'passthru' => [self::COMMAND],
        'popen' => [self::COMMAND], 'proc_open' => [self::COMMAND],
        'fopen' => [self::FILE], 'file' => [self::FILE], 'file_get_contents' => [self::FILE], 'file_put_contents' => [self::FILE],
        'readfile' => [self::FILE], 'unlink' => [self::FILE], 'copy' => [self::FILE, self::FILE], 'rename' => [self::FILE, self::FILE],
        'mkdir' => [self::FILE], 'rmdir' => [self::FILE], 'scandir' => [self::FILE], 'opendir' => [self::FILE], 'gzopen' => [self::FILE],
        'readgzfile' => [self::FILE], 'gzfile' => [self::FILE], 'move_uploaded_file' => [1 => self::FILE], 'parse_ini_file' => [self::FILE],
        'highlight_file' => [self::FILE], 'show_source' => [self::FILE], 'simplexml_load_file' => [self::FILE], 'getimagesize' => [self::FILE],
        'get_headers' => [self::HOST], 'fsockopen' => [self::HOST], 'pfsockopen' => [self::HOST], 'stream_socket_client' => [self::HOST],
        'curl_init' => [self::HOST], 'curl_setopt' => [1 => self::OPTION], 'curl_setopt_array' => [1 => self::OPTIONS],
        'mysqli_query' => [1 => self::MYSQL], 'mysqli_real_query' => [1 => self::MYSQL], 'mysqli_multi_query' => [1 => self::MYSQL],
        'mysqli_prepare' => [1 => self::MYSQL], 'mysqli_execute_query' => [1 => self::MYSQL],
        'pg_query' => [self::PGSQL, self::PGSQL], 'pg_send_query' => [1 => self::PGSQL], 'pg_query_params' => [self::PGSQL, self::PGSQL],
        'pg_prepare' => [1 => self::PGSQL, 2 => self::PGSQL],
        'unserialize' => [self::DATA], 'md5' => [self::HASHED], 'sha1' => [self::HASHED], 'hash' => [1 => self::HASHED], 'hash_hmac' => [1 => self::SIGNED],
    ];

    /** @param array<int|string, mixed> $given the arguments, by place or by name */
    public static function judge(string $function, array $given): void
    {
        if (array_filter(array_keys($given), is_string(...)) !== []) {
            foreach ((new \ReflectionFunction($function))->getParameters() as $i => $one) {
                $given[$i] ??= $given[$one->getName()] ?? null;
            }
        }
        foreach (self::JUDGED[$function] as $place => $as) {
            $value = $given[$place] ?? null;
            if ($as === self::DATA) {
                DataGuard::check(self::text($value), $given[1] ?? null);
            } elseif ($as === self::HASHED) {
                WeaknessGuard::hash($function === 'hash' ? self::text($given[0] ?? null) : $function, self::text($value));
            } elseif ($as === self::SIGNED) {
                WeaknessGuard::signature(self::text($given[0] ?? null), self::text($value), self::text($given[2] ?? null));
            } elseif ($as === self::OPTION) {
                self::option($value, $given[$place + 1] ?? null);
            } elseif ($as === self::OPTIONS) {
                foreach (is_array($value) ? $value : [] as $option => $its) {
                    self::option($option, $its);
                }
            } elseif (is_string($value) || $value instanceof \Stringable || ($as === self::COMMAND && is_array($value) && $value !== [])) {
                self::one($as, is_array($value) ? array_values(array_map(strval(...), $value)) : (string) $value);
            }
        }
    }

    private static function text(mixed $value): string
    {
        return is_scalar($value) || $value instanceof \Stringable ? (string) $value : '';
    }

    /** @param string|list<string> $value */
    private static function one(string $as, string|array $value): void
    {
        match (true) {
            is_array($value), $as === self::COMMAND => CommandGuard::check($value),
            $as === self::HOST => self::address($value),
            $as === self::FILE => preg_match('~^\s*(?:https?|ftps?)://~i', $value) === 1 ? HostGuard::checkUrl($value) : PathGuard::check($value),
            default => SqlGuard::check($value, SqlGuard::dialect($as)),
        };
    }

    private static function option(mixed $option, mixed $value): void
    {
        if (defined('CURLOPT_URL') && $option === CURLOPT_URL && (is_string($value) || $value instanceof \Stringable)) {
            self::address((string) $value);
        }
    }

    private static function address(string $value): void
    {
        $value = trim($value);
        if (stripos($value, 'file:') === 0) {
            PathGuard::check($value);
            return;
        }
        HostGuard::checkHost($value);
    }
}
}

namespace Wiqa\Plain;

use Wiqa\Answer;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Reply\Reply;
use Wiqa\SentFile;
use Wiqa\Visit;
use Wiqa\Wiqa;

if (!\class_exists('Wiqa\Plain\Page', false)) {
/**
 * A request that PHP itself answers. In block mode the page is held back until it ends, or until it is long, so that an answer can
 * take its place. In monitor mode nothing is held and nothing is sent: only what went out is looked at in the end.
 */
final class Page
{
    /** From so much on a page is sent while it is made. */
    private const MOST_HELD = 1_000_000;
    /** Answers that are to arrive while they are made. */
    private const LIVE = '~^(?:content-type:\s*text/event-stream|content-disposition:\s*attachment|x-accel-buffering:\s*no)~i';

    private string $held = '';
    private bool $sent = false;
    /** Did the app throw away what was held back, and the holding with it? */
    private bool $removed = false;
    /** Is the app done? */
    private bool $ended = false;

    private function __construct(private readonly Wiqa $wiqa, private readonly Visit $visit)
    {
    }

    public static function open(Wiqa $wiqa): void
    {
        if (PHP_SAPI === 'cli') {
            return; // a command, no request
        }
        $visit = $wiqa->begin(self::facts(...));
        if ($visit === null) {
            return;
        }
        if ($visit->answer !== null) {
            echo self::send($visit->answer);
            exit;
        }
        $page = new self($wiqa, $visit);
        // registered while the others run, this one comes after those of the app
        register_shutdown_function(static fn () => register_shutdown_function($page->end(...)));
        if (!$visit->blocks()) {
            return;
        }
        ob_start($page->show(...), 1); // each piece is handed over at once
        header_register_callback($page->sendHeaders(...));
        $before = set_exception_handler(null);
        set_exception_handler(static function (\Throwable $error) use ($page, $before): void {
            if ($error instanceof Blocked) {
                $page->refuse();
            } elseif ($before !== null) {
                $before($error);
            } else {
                set_exception_handler(null);
                throw $error; // as if nobody had caught it
            }
        });
    }

    /** What PHP sends for a part of the page. The headers are still to go before the first one. */
    private function show(string $part, int $phase): string
    {
        if (($phase & PHP_OUTPUT_HANDLER_CLEAN) !== 0) {
            $this->removed = ($phase & PHP_OUTPUT_HANDLER_FINAL) !== 0;
            $this->held = '';
            return '';
        }
        if ($this->sent) {
            return $this->visit->blocked() === null ? $part : '';
        }
        $first = $this->held === '';
        $this->held .= $part;
        if ($this->held === '' && !$this->ended) {
            $this->removed = ($phase & PHP_OUTPUT_HANDLER_FINAL) !== 0;
            return ''; // nothing goes out yet, and the app may still set headers
        }
        if (($phase & (PHP_OUTPUT_HANDLER_FINAL | PHP_OUTPUT_HANDLER_FLUSH)) === 0 && strlen($this->held) < self::MOST_HELD
            && !($first && preg_grep(self::LIVE, headers_list()) !== [])) {
            return '';
        }
        [$part, $this->held, $this->sent] = [$this->held, '', true];
        try {
            $answer = $this->wiqa->finish($this->visit, new Reply((int) http_response_code(), self::headers(), static fn (): string => $part));
        } catch (\Throwable) {
            self::status(500); // an answer that could not be judged is not sent in block mode
            return '';
        }
        return $answer === null || headers_sent() ? $part : self::send($answer);
    }

    /** When nothing is held back any more and nothing was sent, the headers alone are the answer. PHP sends them when no class can be loaded. */
    private function end(): void
    {
        $this->ended = true;
        if (!$this->visit->blocks()) {
            $this->wiqa->finish($this->visit, new Reply((int) http_response_code(), self::headers(), null));
        } elseif ($this->removed && !headers_sent()) {
            echo $this->sendHeaders();
        }
    }

    /**
     * The headers go out now. Usually the page was judged before; when the app threw the buffer away, as before a download, the
     * status and the headers are still judged here.
     *
     * @return string the body, when Wiqa answers
     */
    private function sendHeaders(): string
    {
        if ($this->sent) {
            return '';
        }
        $this->sent = true;
        try {
            $answer = $this->wiqa->finish($this->visit, new Reply((int) http_response_code(), self::headers(), null));
        } catch (\Throwable) {
            header_remove();
            self::status(500);
            return '';
        }
        return $answer === null ? '' : self::send($answer);
    }

    /** Nobody caught the refusal: the page ends here. */
    private function refuse(): void
    {
        if ($this->removed && !headers_sent() && $this->visit->blocked() !== null) {
            echo self::send($this->wiqa->refusal($this->visit->blocked(), $this->visit));
        }
    }

    private static function send(Answer $answer): string
    {
        header_remove();
        self::status($answer->status);
        foreach ($answer->headers as $name => $value) {
            header("$name: $value");
        }
        return $answer->body;
    }

    /** @return array<string, list<string>> */
    private static function headers(): array
    {
        $headers = [];
        foreach (headers_list() as $line) {
            [$name, $value] = explode(':', $line, 2) + [1 => ''];
            $headers[strtolower($name)][] = trim($value);
        }
        return $headers;
    }

    private static function facts(): Facts
    {
        $headers = [];
        foreach (function_exists('getallheaders') ? getallheaders() : [] as $name => $value) {
            $headers[strtolower((string) $name)] = (string) $value;
        }
        $target = (string) ($_SERVER['REQUEST_URI'] ?? '/');
        $body = fopen('php://input', 'rb');
        return new Facts(
            ...Facts::rest($_POST, $headers['content-type'] ?? '', $body === false ? null : $body),
            method: (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'),
            path: (string) preg_replace('~^[a-z][a-z0-9+.-]*://[^/]*~i', '', explode('?', $target, 2)[0]),
            query: $_GET,
            body: $_POST,
            cookies: Facts::cookies($_COOKIE),
            headers: $headers,
            peer: $_SERVER['REMOTE_ADDR'] ?? null,
            https: !in_array(strtolower((string) ($_SERVER['HTTPS'] ?? '')), ['', 'off'], true),
            files: iterator_to_array(self::files(), false),
            target: $target,
            socket: $_SERVER['REMOTE_ADDR'] ?? null,
        );
    }

    /** @return iterable<SentFile> */
    private static function files(): iterable
    {
        foreach ($_FILES as $field => $file) {
            yield from self::file((string) $field, $file['name'], $file['type'], $file['tmp_name'], $file['full_path'] ?? '');
        }
    }

    /** @return iterable<SentFile> files sent as f[a][] come as a tree of names, one of types and so on */
    private static function file(string $field, mixed $name, mixed $type, mixed $path, mixed $folders): iterable
    {
        if (!is_array($name)) {
            yield new SentFile($field, (string) $name, (string) $type, (string) $path, null, (string) $folders);
            return;
        }
        foreach ($name as $key => $one) {
            yield from self::file("{$field}[$key]", $one, $type[$key] ?? '', $path[$key] ?? '', is_array($folders) ? $folders[$key] ?? '' : '');
        }
    }

    /** http_response_code() leaves a whole status line as it is, such as WordPress's "HTTP/1.1 302 Found". */
    private static function status(int $code): void
    {
        $names = [400 => 'Bad Request', 403 => 'Forbidden', 413 => 'Content Too Large', 429 => 'Too Many Requests', 500 => 'Internal Server Error'];
        header(($_SERVER['SERVER_PROTOCOL'] ?? 'HTTP/1.1') . " $code " . ($names[$code] ?? 'Refused'), true, $code);
    }
}
}

namespace Wiqa;

if (!\class_exists('Wiqa\Visit', false)) {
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
}

namespace Wiqa;

if (!\class_exists('Wiqa\Facts', false)) {
/** What one request sent, as its framework read it. Arrays are copied only when somebody writes to them. */
final readonly class Facts
{
    private const MOST_BODY = 8_000_000;
    private const MOST_DEPTH = 512;
    /** So much of a body tells whether it is a file or a text. */
    private const START = 1_024;
    private const CONTROLS = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0E\x0F\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1C\x1D\x1E\x1F";

    /**
     * @param string $path as the framework routes by it
     * @param array<mixed> $query
     * @param mixed $body the parsed form or JSON body
     * @param array<string, string> $cookies
     * @param array<string, string> $headers names in lower case
     * @param string|null $peer the visitor's address as the framework gives it
     * @param list<SentFile> $files
     * @param string $target the address as it was sent, with its query: apps keep it in their own log
     * @param string $overflow why the body could not be read whole, or ''
     * @param string $text a body that nobody parsed, as it came: the app may parse it by itself
     * @param list<string> $pairs the names and values of a form as they were sent
     * @param string|null $socket the address the connection came from: a proxy's, when there is one
     * @param string $unread why the body was not looked into, though it cannot hold what an app would parse
     * @param array<mixed> $form what a form holds that PHP did not parse, such as one sent with PUT
     */
    public function __construct(
        public string $method = 'GET',
        public string $path = '/',
        public array $query = [],
        public mixed $body = null,
        public array $cookies = [],
        public array $headers = [],
        public ?string $peer = null,
        public bool $https = false,
        public array $files = [],
        public string $target = '',
        public string $overflow = '',
        public string $text = '',
        public array $pairs = [],
        public ?string $socket = null,
        public string $unread = '',
        public array $form = [],
    ) {
    }

    /** @param array<string, string> $headers */
    public function withHeaders(array $headers): self
    {
        return new self(...[...get_object_vars($this), 'headers' => $headers]);
    }

    /**
     * The names and values of a query or a form as they were sent. PHP keeps the last of a repeated name, writes a.b as a_b
     * and stops at max_input_vars; an app that reads the text by itself gets them all.
     *
     * @return list<string>
     */
    public static function pairs(string $sent): array
    {
        $texts = [];
        foreach (explode('&', $sent) as $pair) {
            foreach (explode('=', $pair, 2) as $text) {
                $texts[] = urldecode($text);
            }
        }
        return $texts;
    }

    /**
     * What a body adds to the parsed one, for the constructor. Never the whole of a huge one is read: the app may be handing it
     * on piece by piece.
     *
     * @param mixed $parsed what the framework made of it
     * @param string $type the Content-Type header
     * @param resource|null $stream at the start of the body; it is put back there when it can be
     * @return array{text?: string, pairs?: list<string>, overflow?: string, unread?: string, form?: array<mixed>}
     */
    public static function rest(mixed $parsed, string $type, mixed $stream): array
    {
        if ($stream === null) {
            return [];
        }
        return self::restOf($parsed, $type, static function (int $most) use ($stream): string {
            $text = (string) stream_get_contents($stream, $most);
            if (stream_get_meta_data($stream)['seekable']) {
                rewind($stream);
            }
            return $text;
        });
    }

    /**
     * The same for a body that is no PHP stream.
     *
     * @param callable(int): string $read gives so many bytes at most
     * @return array{text?: string, pairs?: list<string>, overflow?: string, unread?: string, form?: array<mixed>}
     */
    public static function restOf(mixed $parsed, string $type, callable $read): array
    {
        // PHP reads "application/x-www-form-urlencoded json" as a form
        $type = strtolower(preg_split('/[;,\s]/', trim($type), 2)[0]);
        if ($parsed !== [] && $parsed !== null && ($type === 'multipart/form-data' || preg_match('~[/+]json$~D', $type) === 1)) {
            return [];
        }
        $text = $read(self::MOST_BODY + 1);
        if (strlen($text) > self::MOST_BODY) {
            return self::isFile(substr($text, 0, self::START)) ? ['unread' => 'body-not-inspected'] : ['overflow' => 'too-much-text'];
        }
        $form = $type === 'application/x-www-form-urlencoded';
        $parts = $form && $text !== '' ? ['pairs' => self::pairs($text)] : [];
        if ($form && $text !== '' && ($parsed === [] || $parsed === null)) {
            // it warns of more fields than max_input_vars; NUL as it is stops PHP 8.6, and hid the rest of the form before
            @parse_str(str_replace("\0", '%00', $text), $parts['form']);
        }
        // JSON may say that it is a form
        return $text !== '' && (!$form || str_contains('{[<', ltrim($text)[0] ?? ' ')) ? $parts + ['text' => $text] : $parts;
    }

    /**
     * Cookies by their names: PHP makes an array of a[b]=1, and an app reads that too.
     *
     * @param array<mixed> $cookies
     * @return array<string, string>
     */
    public static function cookies(array $cookies, string $inside = ''): array
    {
        $found = [];
        foreach ($cookies as $name => $value) {
            $name = $inside === '' ? (string) $name : "{$inside}[$name]";
            if (is_array($value)) {
                $found += self::cookies($value, $name);
            } elseif (is_string($value)) {
                $found[$name] = $value;
            }
        }
        return $found;
    }

    /**
     * The body in each way an app may read it: as the framework did, and as JSON or a form whatever type it says it has.
     *
     * @return list<mixed>
     */
    public function bodies(): array
    {
        $json = str_contains('{[', ltrim($this->text)[0] ?? ' ') ? json_decode($this->text, true, self::MOST_DEPTH, JSON_BIGINT_AS_STRING) : null;
        return array_values(array_filter([$this->body, $json, $this->form], static fn (mixed $body): bool => $body !== null && $body !== []));
    }

    private static function isFile(string $start): bool
    {
        return strcspn($start, self::CONTROLS) < strlen($start);
    }
}
}

namespace Wiqa;

if (!\class_exists('Wiqa\ReadBack', false)) {
/**
 * Text the app read back from its database in this request. An attack saved earlier (a user name like x' OR 1=1 -- ) does
 * nothing when it is stored, and goes off when the app reads it and puts it into a statement or a command by hand. So what is
 * read back is judged like what the user sent. Only text that could change a statement is kept: names, numbers and plain
 * sentences never are.
 */
final class ReadBack
{
    private const MOST_TEXTS = 20_000;
    private const MOST_BYTES = 8_000_000;
    private const SHORTEST = 3;
    private const MOST_DEPTH = 3;
    /** What looking for one text costs besides reading the statement, and what asking the index costs for each byte of it. */
    private const SEARCH = 500;
    private const INDEX = 750;
    private const SIGNS = '\'"`;|&$<>#';
    private const WORDS = '~--|/\*|\(\s*select\b|\bunion\b~i';

    /** Rows, or values of single rows. They may be large, and the app may be done with them. */
    private const MOST_WAITING = 50;

    /** @var list<array<mixed>> rows as they came */
    private array $waiting = [];
    private int $held = 0;
    /** @var list<string> */
    private array $texts = [];
    /** @var array<string, true> */
    private array $known = [];
    private int $bytes = 0;
    private ?Places $places = null;

    /**
     * @param mixed $rows a value, a row in any form a driver gives it, or many
     * @param bool $changes may the app still change what is in it?
     */
    public function add(mixed $rows, bool $changes = false): void
    {
        // most rows are never asked about: a few plain ones wait until somebody does
        if (!$changes && is_array($rows) && count($rows) <= self::MOST_WAITING - $this->held && !is_object(reset($rows))) {
            $this->waiting[] = $rows;
            $this->held += count($rows);
            return;
        }
        $this->read();
        $this->take($rows, 0);
    }

    /** Can any text that is kept here stand in this statement? Each holds one of the signs or the words. */
    public static function mayStandIn(string $sql): bool
    {
        return strpbrk($sql, self::SIGNS) !== false || preg_match(self::WORDS, $sql) !== 0;
    }

    private function read(): void
    {
        [$waiting, $this->waiting, $this->held] = [$this->waiting, [], 0];
        foreach ($waiting as $rows) {
            $this->take($rows, 0);
        }
    }

    private function take(mixed $rows, int $depth): void
    {
        if (is_string($rows)) {
            $this->keep($rows);
        } elseif ($depth <= self::MOST_DEPTH && (is_array($rows) || is_object($rows))) {
            $last = null;
            foreach (is_object($rows) ? (array) $rows : $rows as $value) {
                if (is_string($value)) {
                    if ($value !== $last) { // PDO gives each value twice, by name and by place
                        $this->keep($last = $value);
                    }
                } elseif (is_array($value) || $value instanceof \stdClass) {
                    $this->take($value, $depth + 1);
                }
            }
        }
    }

    public function count(): int
    {
        $this->read();
        return count($this->texts);
    }

    /**
     * @param int $longest longer ones cannot be in what is judged
     * @return list<string>
     */
    public function texts(int $longest): array
    {
        $this->read();
        return array_values(array_filter($this->texts, static fn (string $text): bool => strlen($text) <= $longest));
    }

    /**
     * Those that stand in a statement, in any case of letters. An app may read thousands of rows and ask one thing about each.
     *
     * @param int $from leave out so many: they were judged before
     * @return list<string>
     */
    public function within(string $sql, int $from): array
    {
        $this->read();
        $new = count($this->texts) - $from;
        if ($new <= 0) {
            return [];
        }
        $sql = strtolower($sql);
        if ($new * (self::SEARCH + strlen($sql)) <= self::INDEX * strlen($sql)) {
            return array_values(array_filter(array_slice($this->texts, $from), static fn (string $text): bool => str_contains($sql, strtolower($text))));
        }
        $this->places ??= new Places();
        for ($i = $this->places->count(), $n = count($this->texts); $i < $n; $i++) {
            $this->places->add(strtolower($this->texts[$i]));
        }
        return array_map(fn (int $i): string => $this->texts[$i], $this->places->within($sql, $from));
    }

    private function keep(string $text): void
    {
        $length = strlen($text);
        if ($length < self::SHORTEST || (strpbrk($text, self::SIGNS) === false && preg_match(self::WORDS, $text) === 0)) {
            return;
        }
        if (count($this->texts) >= self::MOST_TEXTS || $this->bytes + $length > self::MOST_BYTES) {
            return;
        }
        $mark = hash('xxh128', $text, true);
        if (!isset($this->known[$mark])) {
            $this->known[$mark] = true;
            $this->texts[] = $text;
            $this->bytes += $length;
        }
    }
}
}

namespace Wiqa;

if (!\class_exists('Wiqa\Owner', false)) {
/** Who makes this request, as the app said with Wiqa::setUser(). */
final class Owner
{
    public bool $known = false;
    public bool $admin = false;
    /** @var list<string> the values in an owner column that are this user's */
    public array $values = [];
    /** @var array<string, true> records found to be the user's in this request */
    public array $judged = [];

    /** @param list<int|string|\Stringable> $also */
    public function set(int|string|\Stringable $id, array $also, bool $admin): void
    {
        $this->known = true;
        $this->admin = $admin;
        $this->values = array_map(strval(...), [$id, ...$also]);
        $this->judged = [];
    }

    public function has(mixed $value): bool
    {
        return is_scalar($value) && in_array((string) $value, $this->values, true);
    }
}
}

namespace Wiqa\Door;

use Wiqa\Answer;
use Wiqa\Finding;
use Wiqa\State\Counts;
use Wiqa\Visit;

if (!\class_exists('Wiqa\Door\Door', false)) {
/** Everything before the app is asked: bans, requests from other sites, locked logins, and what the request says by itself. */
final class Door
{
    private const LOCKED_STATUS = 429;
    private const LOCKED = 'محاولات دخول غلط كتير. حاول تاني بعد {minutes} دقيقة. / Too many failed sign-in attempts. Try again in {minutes} minutes.';
    /** So many times the limit for one account may fail from one address over all accounts. */
    private const ALL_ACCOUNTS = 4;
    private const ONE = 'login';
    private const PROXY_HEADERS = ['cf-connecting-ip', 'x-forwarded-for', 'x-real-ip'];
    private const DAY = 86_400;

    /** Leaves the answer in the visit when the app is not to be asked. */
    public static function open(Visit $visit): void
    {
        $wiqa = $visit->wiqa;
        self::checkProxy($visit);
        $banned = $visit->blocks() ? $wiqa->bannedFor($visit->ip) : 0;
        if ($banned > 0) {
            $visit->answer = $wiqa->banned($banned, $visit);
            return;
        }
        self::checkOrigin($visit);
        if ($visit->facts->unread !== '') {
            $visit->notice(new Finding('oversized-input', 'body', $visit->facts->unread));
        }
        if ($visit->blocked() === null) {
            $locked = self::lockedFor($visit);
            if ($locked > 0) {
                $visit->answer = Answer::later(self::LOCKED_STATUS, 'login_locked_by_wiqa', self::LOCKED, $locked, $visit->reference());
                return;
            }
            foreach (Scan::of($visit->facts) as $finding) {
                if (!$wiqa->options->htmlFields->allow($visit->facts->path, $finding)) {
                    $visit->collect($finding);
                }
            }
        }
        if ($visit->blocked() !== null) {
            $visit->answer = $wiqa->refusal($visit->blocked(), $visit);
        }
    }

    /**
     * What became of a login. In block mode it was counted before the app was asked, so that many at once cannot all slip by; here
     * it is taken back when it did not fail.
     *
     * @param bool|null $worked null when the answer does not tell
     * @param bool $mistake could the answer be about another field of the form?
     */
    public static function countLogin(Visit $visit, ?bool $worked, bool $mistake = false): void
    {
        $counts = self::logins($visit);
        if ($counts === []) {
            return;
        }
        if ($mistake) {
            $counts = self::withoutCorrections($visit, $counts);
        }
        if (self::locks($visit)) {
            // a request that names several accounts does not say whose login worked
            $forgiven = $worked === true && count($counts) === 2;
            foreach ($counts as [$count, $name]) {
                $worked === false || $count->takeBack($name, $forgiven && $count->what === self::ONE);
            }
            $locked = $worked === false && max(array_map(static fn (array $one): int => $one[0]->remaining($one[1]), $counts)) > 0;
        } elseif ($worked === true) {
            // only this account's count: logging into an own account between guesses at others' must not start them anew
            count($counts) === 2 && $counts[1][0]->forgive($counts[1][1]);
            return;
        } else {
            $locked = $worked === false && in_array(true, array_map(static fn (array $one): bool => $one[0]->strike($one[1]), $counts), true);
        }
        if ($locked) {
            $visit->note(new Finding('brute-force', $visit->facts->path, $visit->blocks() ? 'login-locked' : 'would-lock-login'));
        }
    }

    /**
     * Secrets that were tried on an account before are a form that is being corrected: no guess at that account, only one more
     * for the address.
     *
     * @param list<array{Counts, string}> $counts
     * @return list<array{Counts, string}>
     */
    private static function withoutCorrections(Visit $visit, array $counts): array
    {
        $mark = Login::mark($visit->facts, Login::accounts($visit->facts) ?? [], $visit->wiqa->store->secret());
        if ($mark === '') {
            return $counts;
        }
        $tried = new Counts($visit->wiqa->store, 'form mistake', 1, $visit->wiqa->options->loginMinutes);
        return array_values(array_filter($counts, static function (array $one) use ($visit, $tried, $mark): bool {
            [$count, $name] = $one;
            if ($count->what !== self::ONE || $tried->strike("$name $mark")) {
                return true;
            }
            if (self::locks($visit)) {
                $count->takeBack($name, false);
            }
            return false;
        }));
    }

    /** Counts this login before it is tried. The seconds until the next one may be, or 0. */
    private static function lockedFor(Visit $visit): int
    {
        if (!self::locks($visit)) {
            return 0;
        }
        $counts = self::logins($visit);
        foreach ($counts as $i => [$count, $name]) {
            $seconds = $count->attempt($name);
            if ($seconds > 0) {
                foreach (array_slice($counts, 0, $i) as [$before, $its]) {
                    $before->takeBack($its, false);
                }
                return $seconds;
            }
        }
        return 0;
    }

    private static function locks(Visit $visit): bool
    {
        return $visit->blocks() && !$visit->spares('brute-force');
    }

    /**
     * What this login counts for: all of its address, and each account it names. Not the path: "/login", "/%6Cogin" and
     * "/login.php/x" may all lead to the same page.
     *
     * @return list<array{Counts, string}>
     */
    private static function logins(Visit $visit): array
    {
        $options = $visit->wiqa->options;
        $accounts = $options->loginLimit === 0 || $visit->ip === null ? null : Login::accounts($visit->facts);
        if ($accounts === null) {
            return [];
        }
        $all = new Counts($visit->wiqa->store, 'logins', $options->loginLimit * self::ALL_ACCOUNTS, $options->loginMinutes);
        $one = new Counts($visit->wiqa->store, self::ONE, $options->loginLimit, $options->loginMinutes);
        // what is only watched, on one path or in monitor mode, locks nobody out elsewhere
        $from = (self::locks($visit) ? '' : 'watched ') . $visit->ip;
        return [[$all, $from], ...array_map(static fn (string $account): array => [$one, "$from $account"], $accounts === [] ? [''] : $accounts)];
    }

    private static function checkOrigin(Visit $visit): void
    {
        $options = $visit->wiqa->options;
        $forged = $options->crossSite === 'off' ? null : CrossSite::check($visit->facts, $options->trustedOrigins);
        if ($forged === null) {
            return;
        }
        if ($options->crossSite === 'block' && $visit->blocks()) {
            $visit->collect($forged);
        } else {
            $visit->note($forged);
        }
    }

    /** Behind a proxy nobody told the app about, all visitors share one address, and a ban would hit them all. */
    private static function checkProxy(Visit $visit): void
    {
        [$options, $facts] = [$visit->wiqa->options, $visit->facts];
        if (($options->banAfter === 0 && $options->loginLimit === 0) || $options->clientIpHeader !== null || $facts->peer !== $facts->socket) {
            return;
        }
        $behind = array_values(array_filter(self::PROXY_HEADERS, static fn (string $name): bool => isset($facts->headers[$name])));
        if ($behind !== [] && $visit->wiqa->store->first('proxy', self::DAY)) {
            $visit->wiqa->say("wiqa: banAfter or loginLimit is set but requests seem to come through a proxy ({$facts->peer}), so every visitor shares one "
                . "address. Tell the framework about its trusted proxies, or set clientIpHeader to '{$behind[0]}'. Until then a ban may hit everyone.");
        }
    }
}
}

namespace Wiqa\Door;

use Wiqa\Facts;
use Wiqa\Finding;

if (!\class_exists('Wiqa\Door\CrossSite', false)) {
/**
 * Cross-site requests (CSRF): another site making a signed-in user's browser change something here. A finding needs a method
 * that changes things, this site's cookies and no Authorization header, and the browser itself saying that the request came
 * from another site. Calls between servers, mobile apps, your own subdomains and old browsers that say nothing are not judged.
 */
final class CrossSite
{
    private const CHANGING = ['POST', 'PUT', 'PATCH', 'DELETE'];
    private const KIND = 'cross-site-request';

    /** @param list<string> $trusted hosts */
    public static function check(Facts $facts, array $trusted): ?Finding
    {
        $headers = $facts->headers;
        $cookies = $facts->cookies !== [] || ($headers['cookie'] ?? '') !== '';
        if (!$cookies || ($headers['authorization'] ?? '') !== '' || !in_array(strtoupper($facts->method), self::CHANGING, true)) {
            return null;
        }
        $origin = $headers['origin'] ?? '';
        $from = $origin === '' || $origin === 'null' ? '' : self::host($origin);
        if ($from !== '' && in_array($from, $trusted, true)) {
            return null;
        }
        $site = strtolower($headers['sec-fetch-site'] ?? '');
        if ($site !== '') {
            return $site === 'cross-site' ? new Finding(self::KIND, 'browser', 'cross-site') : null;
        }
        $own = self::host($headers['host'] ?? '');
        return $from !== '' && $own !== '' && self::site($from) !== self::site($own) ? new Finding(self::KIND, 'browser', 'foreign-origin') : null;
    }

    /**
     * @param array<mixed> $origins 'https://pay.example.com' or 'pay.example.com'
     * @return list<string>
     */
    public static function hosts(array $origins): array
    {
        return array_values(array_filter(array_map(static fn (mixed $origin): string => self::host((string) $origin), $origins)));
    }

    private static function host(string $value): string
    {
        $value = strtolower(trim($value));
        $value = str_contains($value, '://') ? (string) parse_url($value, PHP_URL_HOST) : (string) preg_replace('/:\d*$/', '', $value);
        return trim($value, '[]');
    }

    /** About what one owner has: app.shop.com and api.shop.com are one site. */
    private static function site(string $host): string
    {
        return implode('.', array_slice(explode('.', $host), -2));
    }
}
}

namespace Wiqa\Door;

use Wiqa\Engine\Detect;
use Wiqa\Engine\Upload;
use Wiqa\Facts;
use Wiqa\Finding;
use Wiqa\SentFile;

if (!\class_exists('Wiqa\Door\Scan', false)) {
/**
 * What is judged before the app sees the request: orders of MongoDB ("$ne") where a value belongs, patterns that stall a search,
 * markup that runs script, PHP objects and XML that make the server act when they are read, and uploaded files.
 * SQL, commands, files and addresses are judged later, at the call, where there is no guessing.
 */
final class Scan
{
    private const MOST_DEPTH = 256;
    private const MOST_VALUES = 500_000;
    private const MOST_FILES_REPORTED = 20;
    private const PIECE = 1_048_576;
    private const LONGEST_DECLARATIONS = 4_194_304;
    /** It names the encoding. */
    private const FIRST_LINE = '/^\s*+<\?xml[^>]{0,240}/';
    private const MARK_OF_ORDER = "\xEF\xBB\xBF\xFE\xFF";
    /** <!DOCTYPE a SYSTEM "x" [ declarations ]> with what stands in quotes, comments and instructions taken whole. */
    private const DOCUMENT_TYPE = '~^<!DOCTYPE(?:[^\[>"\']++|"[^"]*+"|\'[^\']*+\')*+(?:>|\[(?:<!--(?:[^-]++|-(?!->))*+-->|<\?(?:[^?]++|\?(?!>))*+\?>|[^\]"\'<]++|"[^"]*+"|\'[^\']*+\'|<(?!!--|\?))*+\]\s*+>)~s';
    /** These start with "$" but do nothing in a filter: JSON Schema, and typed values as MongoDB writes them. */
    private const SCHEMA = ['$schema', '$ref', '$id', '$anchor', '$defs', '$comment', '$vocabulary', '$dynamicRef', '$dynamicAnchor',
        '$oid', '$date', '$numberLong', '$numberInt', '$numberDouble', '$numberDecimal', '$binary', '$uuid', '$timestamp', '$minKey', '$maxKey', '$symbol'];
    /** OData (?$top=10): a name in the address whose value is a text. */
    private const ODATA = ['$filter', '$select', '$top', '$skip', '$orderby', '$count', '$expand', '$format', '$search'];
    private const BRACKET = '/\[\s*(\$[A-Za-z]+)\s*\]/';
    /** serialize() of an object, alone or inside an array. unserialize() runs its __wakeup() and __destruct(). */
    public const OBJECT = '/^\s*(?:[OC]:\+?\d+:"|a:\+?\d+:\{(?s:.*)[;{][OC]:\+?\d+:")/';
    private const SHORTEST_OBJECT = 8;
    /** What such a text begins with, as it is or in base64. */
    private const OBJECT_STARTS = "OCaTQY \t\r\n";
    /** The same in base64: what it starts with. */
    private const ENCODED_OBJECT = '/^(?:Tz|Qz|YT)[A-Za-z0-9+\/_-]{8}/';
    /** Also a declaration put together out of character references: <!ENTITY % a "<!ENT&#x49;TY ..."> */
    private const EXTERNAL = '/<!ENTITY\s+(?:(?:%\s+)?[^\s>]+\s+(?:SYSTEM|PUBLIC)\s|%\s+[^\s>]+\s+(?:"[^"]*+&#|\'[^\']*+&#))/';
    /** Encodings that can write "<!ENTITY" in other letters. No real document uses them. */
    private const DISGUISED = '/<\?xml[^>]{0,200}?encoding\s*=\s*["\'][^"\'>]{0,40}?(?:utf-?7|java|c99)/i';

    /** @var list<Finding> */
    private array $found = [];
    private int $values = 0;
    private string $overflow = '';

    /** @return list<Finding> */
    public static function of(Facts $facts): array
    {
        $scan = new self();
        $scan->walk($facts->query, 'query', 0, self::ODATA);
        $scan->files($facts->files);
        foreach ($facts->bodies() as $body) {
            $scan->walk($body, 'body', 0, []);
        }
        foreach ($facts->cookies as $name => $value) {
            $scan->object($value, "cookie.$name");
        }
        $scan->object($facts->text, 'body');
        $scan->xml($facts->text, 'body');
        if ($scan->overflow !== '') {
            $scan->found[] = new Finding('oversized-input', 'body', $scan->overflow);
        }
        return $scan->found;
    }

    /** @param list<string> $harmless names that start with "$" and mean something else at this place */
    private function walk(mixed $node, string $where, int $depth, array $harmless): void
    {
        $this->values++;
        if ($depth > self::MOST_DEPTH || $this->values > self::MOST_VALUES) {
            $this->overflow = $depth > self::MOST_DEPTH ? 'too-deep' : 'too-many-values';
            return;
        }
        if (is_string($node)) {
            $this->text($node, $where);
            return;
        }
        if (!is_array($node)) {
            return;
        }
        $list = array_is_list($node);
        foreach ($node as $name => $value) {
            if (is_string($name) && str_contains($name, '$')) {
                $this->name($name, $where, $harmless);
            }
            if (is_string($value) && $depth < self::MOST_DEPTH && $this->values < self::MOST_VALUES && self::isNothing($value)) {
                $this->values++;
                continue; // most values end here, before their place is written out
            }
            $this->walk($value, $list ? "{$where}[$name]" : "$where.$name", $depth + 1, []);
            if ($this->overflow !== '') {
                return;
            }
        }
    }

    /** @param list<string> $harmless */
    private function name(string $name, string $where, array $harmless): void
    {
        if (preg_match(self::BRACKET, $name, $order) === 1) {
            $this->found[] = new Finding('nosql-operator', $where . '.' . strstr($name, '[', true), $order[1]);
        } elseif ($name[0] === '$' && !in_array($name, self::SCHEMA, true) && !in_array($name, $harmless, true)) {
            $this->found[] = new Finding('nosql-operator', $where, $name);
        }
    }

    private function text(string $text, string $where): void
    {
        if (strpbrk($text, Detect::SIGNS) !== false) {
            // a sentence that mentions a pattern is no pattern
            if (strpbrk($text, " \t\r\n") === false && Detect::regexRisk($text)) {
                $this->found[] = new Finding('regex-dos', $where, 'nested-quantifier');
            }
            if (Detect::xssRisk($text)) {
                $this->found[] = new Finding('xss', $where, 'script-markup');
            }
            $this->xml($text, $where);
        }
        $this->object($text, $where);
    }

    /** Has the text none of the signs that text() goes by? */
    private static function isNothing(string $text): bool
    {
        return strpbrk($text, Detect::SIGNS) === false && (strlen($text) < self::SHORTEST_OBJECT || !str_contains(self::OBJECT_STARTS, $text[0]));
    }

    private function object(string $text, string $where): void
    {
        $text = str_contains($text, '%') ? rawurldecode($text) : $text;
        if (strlen($text) < self::SHORTEST_OBJECT || !str_contains(self::OBJECT_STARTS, $text[0])) {
            return;
        }
        if (preg_match(self::ENCODED_OBJECT, $text) === 1) {
            $text = (string) base64_decode(strtr($text, '-_', '+/'));
        }
        // a pattern that gives up on a huge text must not read as "nothing found"
        if (preg_match(self::OBJECT, $text) !== 0) {
            $this->found[] = new Finding('unsafe-deserialization', $where, 'php-object');
        }
    }

    private function xml(string $text, string $where): void
    {
        if (!str_contains($text, '<')) {
            return;
        }
        $plain = str_contains($text, "\0") ? str_replace("\0", '', $text) : $text; // UTF-16
        if ((str_contains($plain, '<!ENTITY') && preg_match(self::EXTERNAL, $plain) !== 0) || preg_match(self::DISGUISED, substr($plain, 0, 256)) === 1) {
            $this->found[] = new Finding('xml-external-entity', $where, 'external-entity');
        }
    }

    /** @param list<\Wiqa\SentFile> $files */
    private function files(array $files): void
    {
        $reported = 0;
        foreach ($files as $file) {
            $this->text($file->name, "body.$file->field.filename");
            $stream = $file->stream();
            $detail = Upload::check($file->name, $file->type, $stream ?? '');
            if (is_resource($stream)) {
                fclose($stream);
            }
            if ($detail !== null && $reported++ < self::MOST_FILES_REPORTED) {
                $this->found[] = new Finding('malicious-upload', "body.$file->field", $detail);
            }
            $this->xmlFile($file);
        }
    }

    /**
     * What a file of XML declares before its first element, where alone entities can be declared. So a file is read no further
     * than that, and one that only writes about entities passes.
     */
    private function xmlFile(SentFile $file): void
    {
        $stream = $file->stream();
        if ($stream === null) {
            return;
        }
        $text = ltrim(self::moreOf($stream), self::MARK_OF_ORDER);
        $encoding = preg_match(self::FIRST_LINE, $text, $found) === 1 ? $found[0] : '';
        $declared = $encoding . self::declared($stream, $text);
        fclose($stream);
        if (strlen($declared) > self::LONGEST_DECLARATIONS) {
            $this->found[] = new Finding('xml-external-entity', "body.$file->field", 'external-entity');
        } else {
            $this->xml($declared, "body.$file->field");
        }
    }

    /** @param resource $stream */
    private static function moreOf(mixed $stream): string
    {
        return str_replace("\0", '', (string) stream_get_contents($stream, self::PIECE)); // UTF-16
    }

    /**
     * The document type of an XML text, or '': after any length of comments, and cut when it is too long to be one.
     *
     * @param resource $stream what comes after $text
     */
    private static function declared(mixed $stream, string $text): string
    {
        while (true) {
            $text = ltrim($text);
            $end = str_starts_with($text, '<!--') ? '-->' : (str_starts_with($text, '<?') ? '?>' : '');
            if ($end === '') {
                if (strlen($text) >= strlen('<!DOCTYPE') || ($more = self::moreOf($stream)) === '') {
                    break;
                }
                $text .= $more;
                continue;
            }
            $from = strlen($end) + 1; // "<!-->" does not end what it begins
            while (strlen($text) <= $from && ($more = self::moreOf($stream)) !== '') {
                $text .= $more;
            }
            while (($at = strpos($text, $end, min($from, strlen($text)))) === false) {
                $more = self::moreOf($stream);
                if ($more === '') {
                    return '';
                }
                $text = str_repeat(' ', $from) . substr($text, 1 - $from) . $more;
            }
            $text = substr($text, $at + strlen($end));
        }
        if (!str_starts_with($text, '<!DOCTYPE')) {
            return '';
        }
        while (preg_match(self::DOCUMENT_TYPE, $text, $whole) !== 1) {
            $more = strlen($text) > self::LONGEST_DECLARATIONS ? '' : self::moreOf($stream);
            if ($more === '') {
                return $text;
            }
            $text .= $more;
        }
        return $whole[0];
    }
}
}

namespace Wiqa\Engine;

if (!\class_exists('Wiqa\Engine\Detect', false)) {
/**
 * Value checks on what the user sent: a pattern that can stall a search, and markup that runs script. The same rules as
 * src/detect.rs of the Rust engine.
 */
final class Detect
{
    /** Only a text with one of these can be either. */
    public const SIGNS = '(:<&%';
    private const BLANKS = Text::BLANKS;
    /** The only letters beyond ASCII whose lower case is in it. */
    private const FOLDED = ["\u{212A}" => 'k', "\u{130}" => "i\u{307}"];
    private const ACTIVE_TAGS = ['script', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet', 'base', 'meta'];
    private const LETTERS = 'abcdefghijklmnopqrstuvwxyz';
    private const SHORTEST_HANDLER = 3;

    /** (a+)+, (\w*)*, (.+){2,}, (a|aa)+, ((ab)*)+ : shapes that backtrack without end. */
    public static function regexRisk(string $text): bool
    {
        if (!str_contains($text, '(')) {
            return false;
        }
        $text = Text::plainBlanks($text);
        return self::riskyGroup($text) || self::quantifiedTwice($text);
    }

    private static function riskyGroup(string $text): bool
    {
        $n = strlen($text);
        for ($at = strcspn($text, '(\\'); $at < $n; $at += strcspn($text, '(\\', $at)) {
            if ($text[$at] === '\\') {
                $at += 2; // "\(" is a bracket in the text, not a group
                continue;
            }
            $inside = ++$at;
            [$quantified, $alternation] = [false, false];
            while (true) {
                $at += strcspn($text, '()\\+*}|', $at);
                $sign = $text[$at] ?? '(';
                if ($sign === '(' || $sign === ')') {
                    break;
                }
                $quantified = $quantified || str_contains('+*}', $sign);
                $alternation = $alternation || $sign === '|';
                $at += $sign === '\\' ? 2 : 1;
            }
            if (($text[$at] ?? '') === ')') {
                $after = self::skip($text, $at + 1);
                if (($quantified && self::quantifies($text, $after)) || ($alternation && str_contains('+*', $text[$after] ?? ' '))) {
                    return true;
                }
            }
            $at = $inside; // an escape right behind the group is read again, as one
        }
        return false;
    }

    private static function quantifiedTwice(string $text): bool
    {
        $n = strlen($text);
        for ($at = strcspn($text, '+*}'); $at < $n; $at += strcspn($text, '+*}', $at)) {
            $at++;
            $close = self::skip($text, $at);
            if (($text[$close] ?? '') === ')' && self::quantifies($text, self::skip($text, $close + 1))) {
                return true;
            }
        }
        return false;
    }

    /** Does + or * or {n,m} stand here? */
    private static function quantifies(string $text, int $at): bool
    {
        $sign = $text[$at] ?? '';
        if ($sign !== '{') {
            return $sign === '+' || $sign === '*';
        }
        $digits = strspn($text, Text::DIGITS, $at + 1);
        $at += 1 + $digits;
        if ($digits > 0 && ($text[$at] ?? '') === ',') {
            $at += 1 + strspn($text, Text::DIGITS, $at + 1);
        }
        return $digits > 0 && ($text[$at] ?? '') === '}';
    }

    /**
     * Markup that would run script if a page showed it: <script>, <img onerror=...>, javascript: links, data:text/html.
     * Plain "<", "<3", "a < b" and HTML that cannot run script pass.
     */
    public static function xssRisk(string $text): bool
    {
        if (strpbrk($text, '<:&%') === false) {
            return false;
        }
        if (strpbrk($text, '&%') !== false) {
            $text = Decode::html(rawurldecode($text));
        }
        $text = strtolower(strtr(Text::plainBlanks($text), self::FOLDED));
        return self::activeMarkup($text) || self::scriptLink($text) || self::dataPage($text);
    }

    private static function activeMarkup(string $text): bool
    {
        $clean = 0;
        for ($at = strpos($text, '<'); $at !== false; $at = strpos($text, '<', $at + 1)) {
            if (self::activeTag($text, $at + 1) || self::eventHandler($text, $at + 1, $clean)) {
                return true;
            }
        }
        return false;
    }

    private static function activeTag(string $text, int $at): bool
    {
        $at = self::skip($text, $at);
        if (($text[$at] ?? '') === '/') {
            $at = self::skip($text, $at + 1);
        }
        $length = strspn($text, self::LETTERS, $at, 9);
        return in_array(substr($text, $at, $length), self::ACTIVE_TAGS, true) && !self::isWord($text, $at + $length);
    }

    /** $clean: an earlier tag was read up to there without a handler, so one that ends at the same ">" is not read again. */
    private static function eventHandler(string $text, int $at, int &$clean): bool
    {
        $at = self::skip($text, $at);
        if (strspn($text, self::LETTERS, $at, 1) === 0 || $at + 1 < $clean) {
            return false;
        }
        $end = $at + strcspn($text, '>', $at);
        for ($at++; ($at += strcspn($text, self::BLANKS . '/"\'', $at)) < $end; $at++) {
            if (substr_compare($text, 'on', $at + 1, 2) !== 0) {
                continue;
            }
            $letters = strspn($text, self::LETTERS, $at + 3);
            if ($letters >= self::SHORTEST_HANDLER && ($text[self::skip($text, $at + 3 + $letters)] ?? '') === '=') {
                return true;
            }
        }
        $clean = $end;
        return false;
    }

    private static function scriptLink(string $text): bool
    {
        // Browsers drop tabs and line ends anywhere in a link, and control characters before it. Where a line ended is kept:
        // "JavaScript:" as the first line of a text is a heading.
        $lines = str_contains($text, "\xC2") ? preg_replace('/\xC2[\x80-\x9F]/', "\1", $text) : $text;
        $link = '';
        $ended = [];
        foreach (preg_split('/([\x00-\x1F\x7F]+)/', $lines ?? '', -1, PREG_SPLIT_DELIM_CAPTURE) ?: throw new TooMuch('links') as $i => $part) {
            if ($i % 2 === 0) {
                $link .= $part;
            } elseif ($part[0] === "\n" || $part[0] === "\r") {
                $ended[strlen($link)] = true;
            }
        }
        foreach (['javascript', 'vbscript'] as $scheme) {
            for ($at = strpos($link, $scheme); $at !== false; $at = strpos($link, $scheme, $at + 1)) {
                $before = $at;
                while ($before > 0 && $link[$before - 1] === ' ') {
                    $before--;
                }
                if ($before > 0 && !str_contains('=("\'`', $link[$before - 1])) {
                    continue;
                }
                $colon = self::skip($link, $at + strlen($scheme));
                $next = $link[$colon + 1] ?? ' ';
                if (($link[$colon] ?? '') === ':' && $next !== ' ' && !($before === 0 && isset($ended[$colon + 1]))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static function dataPage(string $text): bool
    {
        for ($at = strpos($text, 'data'); $at !== false; $at = strpos($text, 'data', $at + 1)) {
            if (Text::wordBefore($text, $at)) {
                continue;
            }
            $colon = self::skip($text, $at + 4);
            if (($text[$colon] ?? '') === ':' && substr($text, self::skip($text, $colon + 1), 9) === 'text/html') {
                return true;
            }
        }
        return false;
    }

    private static function skip(string $text, int $at): int
    {
        return $at + strspn($text, self::BLANKS, $at);
    }

    private static function isWord(string $text, int $at): bool
    {
        $next = $text[$at] ?? ' ';
        return $next < "\x80" ? strspn($next, Text::WORD) === 1 : Text::isWideWord(Text::wide($text, $at)[0]);
    }
}
}

namespace Wiqa\Pdo;

use PDOStatement;
use Wiqa\Guard\DatabaseGuard;
use Wiqa\Visit;

if (\class_exists('PDO', false) && !\trait_exists('Wiqa\Pdo\Guarded', false)) {
/** What a guarded connection does besides being a PDO: every statement is judged right before the server gets it. */
trait Guarded
{
    /** @param array<int, mixed>|null $options */
    public function __construct(string $dsn, ?string $username = null, #[\SensitiveParameter] ?string $password = null, ?array $options = null)
    {
        parent::__construct($dsn, $username, $password, $options);
        // PDO refuses this on a persistent connection, where each statement is given its class, and an app's own class is not replaced
        if (!$this->getAttribute(\PDO::ATTR_PERSISTENT) && !isset($options[\PDO::ATTR_STATEMENT_CLASS])) {
            $this->setAttribute(\PDO::ATTR_STATEMENT_CLASS, [Statement::class, [new Link($this)]]);
        }
    }

    /**
     * PDO's own (PHP 8.4) makes a connection without asking the constructor.
     *
     * @param array<int, mixed>|null $options
     */
    public static function connect(string $dsn, ?string $username = null, #[\SensitiveParameter] ?string $password = null, ?array $options = null): static
    {
        return new static($dsn, $username, $password, $options);
    }

    /** @param array<int, mixed> $options */
    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        DatabaseGuard::statement($query, $this->driver());
        if ($this->getAttribute(\PDO::ATTR_PERSISTENT)) {
            $options += [\PDO::ATTR_STATEMENT_CLASS => [Statement::class, [new Link($this)]]];
        }
        return parent::prepare($query, $options);
    }

    public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
    {
        $this->judge($query);
        return $fetchMode === null ? parent::query($query) : parent::query($query, $fetchMode, ...$fetchModeArgs);
    }

    public function exec(string $statement): int|false
    {
        $this->judge($statement);
        return parent::exec($statement);
    }

    private function judge(string $sql): void
    {
        DatabaseGuard::statement($sql, $this->driver());
        DatabaseGuard::values($sql, $this->driver(), [], new Question($this));
        if (($visit = Visit::current()) !== null) {
            $visit->announced = null;
        }
    }

    private function driver(): string
    {
        return (string) $this->getAttribute(\PDO::ATTR_DRIVER_NAME);
    }
}
}

namespace Wiqa\Pdo;

if (\class_exists('PDO', false) && !\class_exists('Wiqa\Pdo\Pdo', false)) {
/**
 * PDO with Wiqa in front of the server: write new \Wiqa\Pdo\Pdo(...) where the app has new \PDO(...). It takes the same
 * arguments and is a \PDO wherever one is asked for.
 */
class Pdo extends \PDO
{
    use Guarded;

    /**
     * The class PHP 8.4 has for this server, with its own functions (\Pdo\Mysql, \Pdo\Pgsql, \Pdo\Sqlite), or this one.
     *
     * @param array<int, mixed>|null $options
     */
    public static function open(string $dsn, ?string $username = null, #[\SensitiveParameter] ?string $password = null, ?array $options = null): \PDO
    {
        $class = PHP_VERSION_ID < 80400 ? self::class : match (strtolower(explode(':', $dsn, 2)[0])) {
            'mysql' => class_exists(\Pdo\Mysql::class) ? Mysql::class : self::class,
            'pgsql' => class_exists(\Pdo\Pgsql::class) ? Pgsql::class : self::class,
            'sqlite' => class_exists(\Pdo\Sqlite::class) ? Sqlite::class : self::class,
            default => self::class,
        };
        return new $class($dsn, $username, $password, $options);
    }
}
}

namespace Wiqa\Pdo;

if (\class_exists('PDO', false) && !\class_exists('Wiqa\Pdo\Link', false)) {
/** The connection a statement belongs to. Held weakly: a connection that waits for its own statements would never close. */
final class Link
{
    /** @var \WeakReference<\PDO> */
    private \WeakReference $pdo;

    public function __construct(\PDO $pdo)
    {
        $this->pdo = \WeakReference::create($pdo);
    }

    public function pdo(): ?\PDO
    {
        return $this->pdo->get();
    }
}
}

namespace Wiqa\Pdo;

use PDO as BasePdo;
use Wiqa\Guard\DatabaseGuard;
use Wiqa\Visit;

if (\class_exists('PDO', false) && !\class_exists('Wiqa\Pdo\Statement', false)) {
/** Knows what is bound to it, which is judged when it runs, and keeps the texts that are read back. */
class Statement extends \PDOStatement
{
    /** @var array<int|string, mixed> by place from 1, or by name */
    private array $bound = [];
    /** @var array<int|string, mixed> variables the app's rows are written into */
    private array $columns = [];

    protected function __construct(private readonly Link $link)
    {
    }

    public function bindValue(string|int $param, mixed $value, int $type = BasePdo::PARAM_STR): bool
    {
        unset($this->bound[$param]);
        $this->bound[$param] = $value;
        return parent::bindValue($param, $value, $type);
    }

    public function bindParam(string|int $param, mixed &$var, int $type = BasePdo::PARAM_STR, int $maxLength = 0, mixed $driverOptions = null): bool
    {
        unset($this->bound[$param]);
        $this->bound[$param] = &$var;
        return parent::bindParam($param, $var, $type, $maxLength, $driverOptions);
    }

    public function bindColumn(string|int $column, mixed &$var, int $type = BasePdo::PARAM_STR, int $maxLength = 0, mixed $driverOptions = null): bool
    {
        $this->columns[$column] = &$var;
        return parent::bindColumn($column, $var, $type, $maxLength, $driverOptions);
    }

    /** @param array<int|string, mixed>|null $params */
    public function execute(?array $params = null): bool
    {
        $visit = Visit::current();
        if ($visit !== null) {
            if ($visit->announced !== $this->queryString) {
                $this->judge($params);
            }
            $visit->announced = null;
        }
        return $params === null ? parent::execute() : parent::execute($params);
    }

    public function fetch(int $mode = BasePdo::FETCH_DEFAULT, int $cursorOrientation = BasePdo::FETCH_ORI_NEXT, int $cursorOffset = 0): mixed
    {
        return $this->kept(parent::fetch($mode, $cursorOrientation, $cursorOffset));
    }

    /** @return array<mixed> */
    public function fetchAll(int $mode = BasePdo::FETCH_DEFAULT, mixed ...$args): array
    {
        return $this->kept(parent::fetchAll($mode, ...$args));
    }

    public function fetchColumn(int $column = 0): mixed
    {
        return $this->kept(parent::fetchColumn($column));
    }

    /** @param array<mixed> $constructorArgs */
    public function fetchObject(?string $class = 'stdClass', array $constructorArgs = []): object|false
    {
        return $this->kept(parent::fetchObject($class, $constructorArgs));
    }

    public function getIterator(): \Iterator
    {
        foreach (parent::getIterator() as $key => $row) {
            yield $key => $this->kept($row);
        }
    }

    /** @param array<int|string, mixed>|null $params */
    private function judge(?array $params): void
    {
        $pdo = $this->link->pdo();
        if ($pdo === null) {
            return;
        }
        $values = [];
        foreach ($params ?? $this->bound as $place => $value) {
            $values[is_int($place) && $params === null ? $place - 1 : $place] = $value;
        }
        DatabaseGuard::values($this->queryString, (string) $pdo->getAttribute(BasePdo::ATTR_DRIVER_NAME), $values, new Question($pdo));
    }

    /**
     * @template T
     * @param T $rows
     * @return T
     */
    private function kept(mixed $rows): mixed
    {
        if ($rows !== false && $rows !== null) {
            $rows === true ? DatabaseGuard::readBack($this->columns, true) : DatabaseGuard::readBack($rows);
        }
        return $rows;
    }
}
}

namespace Wiqa\Pdo;

if (\class_exists('PDO', false) && !\class_exists('Wiqa\Pdo\Question', false)) {
/** Asks who owns a record, on the app's own connection and in its own transaction. */
final readonly class Question
{
    private const SAVEPOINT = 'wiqa_owner';

    public function __construct(private \PDO $pdo)
    {
    }

    /**
     * @param list<int|string> $values
     * @return list<array<string, mixed>>
     */
    public function __invoke(string $sql, array $values): array
    {
        // on PostgreSQL a question that fails would end the app's transaction with it
        $careful = $this->pdo->inTransaction() && $this->pdo->getAttribute(\PDO::ATTR_DRIVER_NAME) === 'pgsql';
        if (!$careful) {
            return $this->ask($sql, $values);
        }
        $this->pdo->exec('SAVEPOINT ' . self::SAVEPOINT);
        try {
            $rows = $this->ask($sql, $values);
        } catch (\Throwable $error) {
            $this->pdo->exec('ROLLBACK TO SAVEPOINT ' . self::SAVEPOINT);
            throw $error;
        }
        $this->pdo->exec('RELEASE SAVEPOINT ' . self::SAVEPOINT);
        return $rows;
    }

    /**
     * @param list<int|string> $values
     * @return list<array<string, mixed>>
     */
    private function ask(string $sql, array $values): array
    {
        $statement = $this->pdo->prepare($sql);
        if ($statement === false) {
            throw new \RuntimeException($this->pdo->errorInfo()[2] ?? 'cannot prepare');
        }
        foreach ($values as $i => $value) {
            $statement->bindValue($i + 1, $value, is_int($value) ? \PDO::PARAM_INT : \PDO::PARAM_STR);
        }
        if (!$statement->execute()) {
            throw new \RuntimeException($statement->errorInfo()[2] ?? 'cannot run');
        }
        return $statement->fetchAll(\PDO::FETCH_ASSOC);
    }
}
}

namespace Wiqa\Guard;

use Wiqa\Visit;

if (!\class_exists('Wiqa\Guard\DatabaseGuard', false)) {
/** All that is judged about a statement, for whatever sends it to the database: PDO, Laravel, Doctrine. */
final class DatabaseGuard
{
    /** The text of a statement, before it is prepared or run. */
    public static function statement(string $sql, string $driver): void
    {
        SqlGuard::check($sql, SqlGuard::dialect($driver));
    }

    /**
     * What it writes and whose records it names, right before it runs.
     *
     * @param array<int|string, mixed> $values bound to it: by place from 0, or by name
     * @param callable(string, list<mixed>): iterable<array<string, mixed>> $ask runs a SELECT on the same connection
     */
    public static function values(string $sql, string $driver, array $values, callable $ask): void
    {
        if (Visit::current() === null) {
            return;
        }
        $dialect = SqlGuard::dialect($driver);
        $sql = str_replace('??', '@@', $sql); // how PDO writes an operator with a "?" in it: no place for a value
        MassGuard::check($sql, $dialect, $values);
        OwnerGuard::check($sql, $dialect, $values, $ask);
    }

    /** Keeps text that comes back, to know it again when the app puts it into a statement by hand. */
    public static function readBack(mixed $rows, bool $changes = false): void
    {
        Visit::current()?->stored->add($rows, $changes);
    }
}
}

namespace Wiqa\Guard;

use Wiqa\Engine\Many;
use Wiqa\Engine\Sql;
use Wiqa\Finding;
use Wiqa\ReadBack;
use Wiqa\Visit;

if (!\class_exists('Wiqa\Guard\SqlGuard', false)) {
/** Judges a statement right before the database gets it. */
final class SqlGuard
{
    /** How PDO and Laravel name a server, where the engine has another name for it. */
    private const DIALECTS = [
        'pgsql' => 'postgresql', 'sqlsrv' => 'mssql', 'dblib' => 'mssql', 'odbc' => '', 'oci' => 'oracle', 'cubrid' => '',
    ];
    /**
     * Texts people type that most statements hold too: quotes stand around every name Laravel writes, and "is null" in every
     * query on a table with soft deletes. PHP forgets the statements it has seen, so these are known by themselves. None of
     * them can carry an attack alone: what a second value adds is judged by itself.
     */
    private const COMMON = [
        "'" => true, '"' => true, '`' => true, '-' => true, '/' => true, '|' => true, ';' => true,
        'is null' => true, 'is not null' => true, 'not null' => true, 'order by' => true, 'group by' => true, 'insert into' => true,
        'delete from' => true, 'select *' => true, 'select * from' => true, 'select distinct' => true, 'left join' => true, 'inner join' => true,
    ];
    /** Signs alone, without a quote or a comment among them, and the ends Eloquent gives its queries. */
    private const EVERYDAY = '/^(?:[()=<>*?,.\s]+|(?:select )?count\(\*\)(?: as aggregate)?|limit \d+(?: offset \d+)?|offset \d+)$/D';

    private const FEW = 1_000;

    /** The engine's name for a server, from the one PDO, Laravel or Doctrine gives it. */
    public static function dialect(string $driver): string
    {
        return self::DIALECTS[$driver] ?? $driver;
    }

    /** @param string $dialect from dialect() */
    public static function check(string $sql, string $dialect): void
    {
        if (Visit::current()?->isAgain($sql, $dialect) === true) {
            return;
        }
        Visit::judge('sql', static function (Visit $visit) use ($sql, $dialect): void {
            $judged = $visit->passed("$dialect $sql");
            if ($judged === Visit::FOR_GOOD || ($judged !== null && $judged === $visit->stored->count())) {
                return;
            }
            $finding = $judged === null && $visit->mayChange($sql) ? Sql::check($sql, self::judged($visit), $dialect, true, self::long($visit, strlen($sql))) : null;
            if ($finding !== null && !$visit->handle($finding)) {
                return;
            }
            $asksStored = ReadBack::mayStandIn($sql);
            $stored = $asksStored ? self::worth($visit->notSent($visit->stored->within($sql, $judged ?? 0))) : [];
            $second = $stored === [] ? null : Sql::check($sql, $stored, $dialect, true);
            if ($second !== null) {
                $visit->handle(new Finding('second-order-injection', $second->location, $second->kind));
            } elseif ($finding === null) {
                $visit->passStatement($sql, $dialect, $asksStored ? $visit->stored->count() : Visit::FOR_GOOD);
            }
        });
    }

    /** @return list<string>|Many */
    private static function judged(Visit $visit): array|Many
    {
        return $visit->derived('sql', static function (array $texts): array|Many {
            $judged = self::worth($texts);
            return count($judged) > self::FEW ? new Many($judged) : $judged;
        });
    }

    /**
     * @param list<string> $texts
     * @return list<string> those that can be an attack, in lower case
     */
    private static function worth(array $texts): array
    {
        $judged = [];
        foreach ($texts as $text) {
            $text = strtolower($text);
            if (!isset(self::COMMON[$text]) && Sql::meaningful($text) && preg_match(self::EVERYDAY, $text) !== 1) {
                $judged[] = $text;
            }
        }
        return $judged;
    }

    /** @return iterable<string> */
    private static function long(Visit $visit, int $most): iterable
    {
        foreach ($visit->inputs()->long($most) as $text) {
            yield strtolower($text);
        }
    }
}
}

namespace Wiqa;

if (!\class_exists('Wiqa\Sent', false)) {
/** Goes through all that a request sent. What is made of each text is up to who reads it: Inputs, or Glance. */
abstract class Sent
{
    protected const MOST_DEPTH = 256;
    /** Path parameters start this early at the latest. */
    private const MOST_SEGMENTS = 32;

    protected string $overflow = '';

    /** More that turned out to be the user's: the parameters of the route that was found, or a request inside this one. */
    public function add(mixed $sent): void
    {
        if (!$sent instanceof Facts) {
            $this->walk($sent, 0);
            return;
        }
        $this->walk($sent->query, 0);
        $this->walk($sent->body, 0);
        $this->walk($sent->pairs, 0);
        $this->text($sent->text, 0);
        $this->path($sent->path);
        $this->text($sent->target, 0);
        $this->walk(Facts::pairs(explode('?', $sent->target, 2)[1] ?? ''), 0);
        $this->walk($sent->cookies, 0);
        foreach ($sent->files as $file) {
            $this->walk([$file->field, $file->name, $file->folders, $file->type], 0);
        }
        foreach ($sent->headers as $name => $value) {
            if ($name !== 'cookie') {
                $this->text($value, 0); // apps log the browser, the address before the proxy... and build queries from them
            }
            if ($name === 'authorization' && strncasecmp($value, 'basic ', 6) === 0) {
                $this->walk(explode(':', (string) base64_decode(substr($value, 6)), 2), 0);
            }
        }
        $this->overflow = $this->overflow === '' ? $sent->overflow : $this->overflow;
    }

    /** @param int $decoded how far inside another text it was */
    abstract protected function text(string $sent, int $decoded): void;

    abstract protected function number(int|float $sent): void;

    protected function walk(mixed $node, int $depth, int $decoded = 0): void
    {
        if ($this->overflow !== '') {
            return;
        }
        if ($depth > self::MOST_DEPTH) {
            $this->overflow = 'too-deep';
        } elseif (is_string($node)) {
            $this->text($node, $decoded);
        } elseif (is_int($node) || is_float($node)) {
            $this->number($node);
        } elseif (is_array($node) || $node instanceof \stdClass) {
            foreach ((array) $node as $key => $value) {
                if (is_string($key)) {
                    $this->text($key, $decoded);
                }
                $this->walk($value, $depth + 1, $decoded);
            }
        }
    }

    private function path(string $path): void
    {
        $this->text(rawurldecode($path), 0);
        $segments = explode('/', trim($path, '/'));
        foreach ($segments as $segment) {
            $this->text(rawurldecode($segment), 0);
        }
        // a parameter may take in the rest of the path, slashes and all: /page/{slug} with slug = .*
        for ($i = 1; $i < min(count($segments) - 1, self::MOST_SEGMENTS); $i++) {
            $this->text(rawurldecode(implode('/', array_slice($segments, $i))), 0);
        }
    }
}
}

namespace Wiqa;

use Wiqa\Engine\Text;

if (!\class_exists('Wiqa\Glance', false)) {
/**
 * Tells in a moment that nothing the user sent can stand in a plain statement ("select * from users where id = ?") in a way
 * that changes it. Inputs makes dozens of forms of every text to find that out, and PHP would do it again in every request.
 *
 * "No" is certain, and "maybe" is judged by Sql with all the forms, so this only ever saves work. Why it is certain: a form
 * that changes a statement holds a sign or a keyword of it and something beside that. Those pairs are looked for in the texts
 * as they were sent and decoded, of which every form is either a part that begins at a certain place, or a whole that is
 * made here too. GlanceTest and tools/glance.php hold it against the whole check.
 */
final class Glance extends Sent
{
    private const MOST_BYTES = 65_536;
    private const MOST_TEXTS = 2_000;
    private const MOST_DECODING = 2;
    private const KEYWORDS = 'or|and|not|union|select|insert|update|delete|drop|exec|execute|sleep|benchmark|waitfor|having|order|group|limit|offset|like|null|into|from|where';
    /** Quoted names that are a word of SQL, which a text in quotes may be on purpose. */
    private const WORDS = self::KEYWORDS . '|xor|is|in|i?like|rlike|regexp|glob|match|between|div|mod|collate';
    /** Names, numbers, places for values and plain quoted names. Any other statement is judged with all the forms. */
    private const STATEMENT = '~^(?:[\w\s()=<>*?,.:@]++|(?<![\w"\'`:@])(["\'`])(?!(?:' . self::WORDS . ')\1)\w++\1(?![\w"\'`:@]))*+;?\s*+$~D';
    /**
     * What a form that changes the statement holds at least one of: a sign or a quote with what is beside it, or a keyword
     * with what is beside it. SqlGuard leaves out signs alone, and one word alone changes nothing.
     */
    private const PAIR = '~(?=([^\s()=<>*?,.]\s*+[()=<>*?,.;]|[()=<>*?,.]\s*+[^\s()=<>*?,.]|["\'`]\s++[^\s]|[^\s]\s++["\'`]'
        . '|["\'`](?:' . self::WORDS . ')|(?:' . self::WORDS . ')["\'`]'
        . '|(?:' . self::KEYWORDS . ')(?!\w)\s*+\S|\S\s*+(?<!\w)(?:' . self::KEYWORDS . ')))~';
    /** Arabic letters stay Arabic in every spelling: a form that holds one is in no plain statement. */
    private const ARABIC = '/\xD8[\xA7-\xBF]|\xD9[\x81-\x88]/';
    /** Letters that other letters become in upper or lower case, and that are ASCII then. */
    private const CASED = '/\xC3\x9F|\xC4[\xB0\xB1]|\xC5\xBF|\xE1\xBA|\xE2\x84\xAA|\xEF\xAC/';
    private const BLANKS = " \t\r\n";
    private const MARK = "\x01";

    private const SIGNS = '()=<>*?,.;:@"\'`';
    private const KEYWORD_ENDS = '~(?=(' . self::KEYWORDS . ')(?!\w)\s*+(\S))~';
    private const KEYWORD_BEGINS = '~(\S)(?=\s*+(?<!\w)(' . self::KEYWORDS . '))~';
    /** What the essence is without, beside a sign. */
    private const BESIDE_LINE = '~[()=<>*?,.;:@"\'`]\s*+_|_\s*+[()=<>*?,.;:@"\'`]~';
    /** Texts with one of these are read one by one: a tag or a backslash that goes brings together what stood apart. */
    private const APART = '\\<';
    private const DROPPED = '/[\s\0_\x80-\xFF]++/';
    private const MOST_NESTED = 200;
    private const MAY_BE_BASE64 = '~[A-Za-z0-9+/_=-]{8,}+~';
    private const MOST_BASE64 = 100;

    /** @var list<string> all that was sent */
    private array $sent = [];
    /** How many of them parts and wholes were made of. */
    private int $taken = 0;
    /** All texts at once without what the forms change, or false when that does not tell enough. */
    private string|false|null $essence = null;
    /** The texts as sent and decoded, each after a MARK, in lower case: a form may be any part of them that may begin where it does. */
    private string $parts = self::MARK;
    /** @var array<string, true> forms that an app uses whole or not at all, in lower case */
    private array $wholes = [];
    /** @var array<string, int> */
    private array $read = [];
    private bool $ticked = false;

    /** Could anything that was sent change this statement? False is certain. */
    public function mayChange(string $sql): bool
    {
        if ($this->overflow !== '') {
            return true;
        }
        $sql = strtolower($sql);
        if (preg_match(self::STATEMENT, $sql) !== 1) {
            return true;
        }
        return $this->mayHold($sql) && (preg_match_all(self::PAIR, $sql, $pairs, PREG_OFFSET_CAPTURE) === false || $this->holds($sql, $pairs[1]));
    }

    /** @param list<array{string, int}> $pairs */
    private function holds(string $sql, array $pairs): bool
    {
        for (; $this->taken < count($this->sent); $this->taken++) {
            $this->take($this->sent[$this->taken], 0);
        }
        if ($this->overflow !== '' || ($this->ticked && str_contains($sql, '`'))) {
            return true;
        }
        foreach ($this->wholes as $whole => $_) {
            if (str_contains($sql, (string) $whole)) {
                return true;
            }
        }
        foreach ($pairs as [$pair, $at]) {
            for ($place = strpos($this->parts, $pair); $place !== false; $place = strpos($this->parts, $pair, $place + 1)) {
                if ($this->mayBegin($place, $sql, $at, $at + strlen($pair))) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The first look, at all texts at once: is a sign, a quote or a keyword of the statement in them with what is beside it? */
    private function mayHold(string $sql): bool
    {
        $essence = $this->essence ??= $this->essence();
        if ($essence === false || (str_contains($sql, '`') && str_contains($essence, '`')) || (str_contains($sql, '_') && preg_match(self::BESIDE_LINE, $sql) !== 0)) {
            return true;
        }
        $bare = (string) preg_replace(self::DROPPED, '', $sql);
        $last = strlen($bare) - 1;
        for ($at = strcspn($bare, self::SIGNS); $at <= $last; $at += 1 + strcspn($bare, self::SIGNS, $at + 1)) {
            if (($at > 0 && str_contains($essence, $bare[$at - 1] . $bare[$at])) || ($at < $last && str_contains($essence, $bare[$at] . $bare[$at + 1]))) {
                return true;
            }
        }
        foreach ([self::KEYWORD_ENDS, self::KEYWORD_BEGINS] as $beside) {
            if (preg_match_all($beside, $sql, $found) === false) {
                return true;
            }
            foreach ($found[1] as $i => $first) {
                if (str_contains($essence, trim($first . $found[2][$i], '_'))) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Every form of a text that a plain statement can hold is a part of this, but for the blanks and "_" that both are without:
     * what decodes one text decodes them all in a row, since none reaches over a MARK.
     */
    private function essence(): string|false
    {
        $readings = [self::MARK . implode(self::MARK, $this->sent) . self::MARK];
        if (strlen($readings[0]) > self::MOST_BYTES) {
            return false;
        }
        for ($first = 0, $level = 0; $level < self::MOST_DECODING; $level++) {
            $end = count($readings);
            foreach (array_slice($readings, $first) as $reading) {
                array_push($readings, ...self::unescaped($reading));
            }
            $first = $end;
        }
        $nested = 0;
        foreach ($readings as $reading) {
            $nested = max($nested, substr_count($reading, '[') + substr_count($reading, '{'));
        }
        if ($nested > self::MOST_NESTED) {
            return false;
        }
        foreach ($nested > 0 ? array_slice($readings, $first) : [] as $reading) {
            if (self::unescaped($reading) !== []) {
                return false; // what JSON holds is decoded again
            }
        }
        $essence = '';
        foreach (array_unique($readings) as $reading) {
            if (strpbrk($reading, self::APART) !== false || self::holdsBase64($reading)) {
                return false;
            }
            if (preg_match('/[\x80-\xFF]/', $reading) === 1) {
                if (preg_match('//u', $reading) !== 1 || preg_match(self::CASED, $reading) === 1) {
                    return false;
                }
                $reading = Spelling::changed(Spelling::ascii($reading), 1);
            }
            $bare = strtolower((string) preg_replace(self::DROPPED, '', $reading));
            $essence .= strpbrk($bare, '\'"`') === false ? $bare : $bare . strrev($bare);
        }
        return $essence;
    }

    /** @return list<string> what it may have been encoded from, when that is another text */
    private static function unescaped(string $text): array
    {
        $forms = [];
        if (strpbrk($text, '%+') !== false && ($form = urldecode($text)) !== $text) {
            $forms[] = $form;
        }
        if (str_contains($text, '&') && ($form = html_entity_decode($text, ENT_QUOTES | ENT_HTML5)) !== $text) {
            $forms[] = $form;
        }
        return $forms;
    }

    /** Does anything in it decode to a text? Then that one is to be read too. */
    private static function holdsBase64(string $text): bool
    {
        if (preg_match_all(self::MAY_BE_BASE64, $text, $found) > self::MOST_BASE64) {
            return true;
        }
        foreach ($found[0] as $one) {
            $bytes = (string) base64_decode(strtr($one, '-_', '+/')); // of a few letters hardly any are a text
            if (preg_match('/[\x00-\x08\x0E-\x1F]/', $bytes) === 0 && preg_match('//u', $bytes) === 1) {
                return true;
            }
        }
        return false;
    }

    /** Does a form begin at this place of the texts, or before it with nothing but what the statement holds there too? */
    private function mayBegin(int $place, string $sql, int $at, int $end): bool
    {
        while (true) {
            $sign = $this->parts[$place];
            $before = $this->parts[$place - 1];
            if (str_contains(self::MARK . ",;|&0@+$\v\f\0", $before) || (str_contains('\'"`', $sign) && $this->isFirstQuote($place))) {
                return true;
            }
            if (str_contains(self::BLANKS, $before)) {
                $solid = $place - 1;
                while (str_contains(self::BLANKS, $this->parts[$solid])) {
                    $solid--;
                }
                // a text is parted at its lines, and at its blanks too, but such a part holds none
                if (str_contains(self::MARK . ",;|&\v\f\0", $this->parts[$solid]) || strpbrk(substr($this->parts, $solid, $place - $solid), "\r\n") !== false || strcspn($sql, self::BLANKS, $at, $end - $at) === $end - $at) {
                    return true;
                }
            }
            if ($at === 0 || $sql[$at - 1] !== $before) {
                return false;
            }
            $place--;
            $at--;
        }
    }

    /** From its first quote on a text is a form of its own. */
    private function isFirstQuote(int $place): bool
    {
        $start = (int) strrpos($this->parts, self::MARK, $place - strlen($this->parts));
        return $start + strcspn($this->parts, '\'"`', $start) === $place;
    }

    protected function number(int|float $sent): void
    {
        // no number holds what a plain statement could be changed by
    }

    protected function text(string $sent, int $decoded): void
    {
        if ($decoded > 0) {
            $this->take($sent, $decoded);
        } elseif ($sent !== '') {
            $this->sent[] = $sent;
            $this->essence = null;
        }
    }

    private function take(string $sent, int $decoded): void
    {
        $length = strlen($sent);
        $isWord = strspn($sent, Text::WORD) === $length;
        if (($isWord && $length < Inputs::SHORTEST_BASE64) || $this->overflow !== '') {
            return; // one word changes nothing
        }
        $text = $isWord ? $sent : Inputs::trimmed($sent);
        if ($text === '' || ($this->read[$text] ?? PHP_INT_MAX) <= $decoded) {
            return;
        }
        $this->read[$text] = $decoded;
        if (strlen($this->parts) + $length > self::MOST_BYTES || count($this->read) > self::MOST_TEXTS) {
            $this->overflow = 'too-much-text';
            return;
        }
        if (strspn($text, Text::WORD) === strlen($text)) {
            foreach (Inputs::decoded($text) as $form) {
                $this->take($form, $decoded + 1); // base64 looks like a word
            }
            return;
        }
        foreach (self::readings($text) as $reading) {
            $this->reading($reading, $decoded);
        }
    }

    /** @return list<string> the text, and all it may have been encoded from */
    private static function readings(string $text): array
    {
        $readings = [$text];
        for ($i = 0, $level = 0; $level < self::MOST_DECODING; $level++) {
            for ($end = count($readings); $i < $end; $i++) {
                if (!Inputs::isEncoded($readings[$i])) {
                    continue;
                }
                foreach (Inputs::decoded($readings[$i]) as $form) {
                    $form = Inputs::trimmed($form);
                    if ($form !== '' && !in_array($form, $readings, true)) {
                        $readings[] = $form;
                    }
                }
            }
        }
        return $readings;
    }

    private function reading(string $text, int $decoded): void
    {
        $this->parts .= strtolower($text) . self::MARK;
        $this->ticked = $this->ticked || str_contains($text, '`');
        $this->json($text, $decoded);
        if (str_contains($text, '\\')) {
            $this->whole($form = Inputs::trimmed(stripslashes($text)));
            $this->json($form, $decoded);
        }
        if (str_contains($text, '<')) {
            $this->whole($form = Inputs::trimmed(strip_tags($text)));
            $this->json($form, $decoded);
            $this->whole(trim((string) preg_replace('/<[^>]*+>/', ' ', $text)));
        }
        if (preg_match('/[\x80-\xFF]/', $text) === 1) {
            $this->spelled($text);
            return;
        }
        $this->whole($text);
        if (strpbrk($text, " \t\r\n\v\f") !== false) {
            $words = preg_split('/\s+/', $text, -1, PREG_SPLIT_NO_EMPTY);
            foreach ([' ', '', '_'] as $between) { // a plain statement holds none of the others
                $this->whole(implode($between, $words));
            }
        }
        if (strpbrk($text, '\'"`') !== false) {
            $this->whole(trim(strrev($text)));
        }
    }

    /** A text with letters beyond ASCII is in no plain statement as it is, but may be in another spelling. */
    private function spelled(string $text): void
    {
        if (preg_match(self::ARABIC, strpbrk($text, '\'"`') ?: $text) === 1) {
            return; // so does the part from the first quote on, the only one that is a form without what is before it
        }
        // what is no UTF-8 becomes a sign that they put for it
        if ((preg_match(self::CASED, $text) === 1 || preg_match('//u', $text) !== 1) && function_exists('mb_strtolower')) {
            $this->whole(Inputs::trimmed(mb_strtolower($text, 'UTF-8')));
            $this->whole(Inputs::trimmed(mb_strtoupper($text, 'UTF-8')));
        }
        $words = Rewritten::words($text);
        foreach (count($words) < 2 ? [] : [' ', '', '_'] as $between) {
            $this->whole(implode($between, $words));
        }
        $plain = Spelling::ascii($text);
        foreach ([$plain, Spelling::changed($text, 1), Spelling::changed($plain, 1)] as $form) {
            if ($form !== $text) {
                $this->whole(trim($form));
                $this->whole(trim((string) strpbrk($form, '\'"`')));
            }
        }
    }

    private function whole(string $form): void
    {
        if ($form !== '' && preg_match('/[\x80-\xFF]/', $form) === 0 && strspn($form, Text::WORD) < strlen($form)) {
            $this->wholes[strtolower($form)] = true;
        }
    }

    private function json(string $text, int $decoded): void
    {
        if ($decoded >= self::MOST_DECODING || $text === '' || ($text[0] !== '{' && $text[0] !== '[')) {
            return;
        }
        $parsed = json_decode($text, true, self::MOST_DEPTH, JSON_BIGINT_AS_STRING);
        if (json_last_error() === JSON_ERROR_DEPTH) {
            $this->overflow = 'too-deep';
        } else {
            $this->walk($parsed, 0, $decoded + 1);
        }
    }
}
}

namespace Wiqa;

if (!\class_exists('Wiqa\Spelling', false)) {
/** The spellings that apps store and search by, as tables for strtr(). The same as in forms.rs in the engine. */
final class Spelling
{
    /** A text without any of these holds no sign of ascii(), or of unmarked(): most Arabic text is known at once. */
    private const MAY_BE_ASCII = '/[\xC2\xCA\xDB\xE2\xE3\xEF]|\xD9[\xA0-\xA9]/';
    private const MAY_BE_MARKED = '/[\xC3-\xC5\xCC\xCD\xE2\xEF]|\xD9[\x80\x8B-\x9F\xB0]/';
    /** The changes that are small, each made or not after the two above. */
    private const LETTERS = [
        ["\u{622}" => "\u{627}", "\u{623}" => "\u{627}", "\u{625}" => "\u{627}", "\u{671}" => "\u{627}"],
        ["\u{649}" => "\u{64A}"],
        ["\u{629}" => "\u{647}"],
    ];
    public const CHANGES = 5;

    /** Full width signs, curly quotes, dashes, and Arabic and Persian digits as their ASCII ones. */
    public static function ascii(string $text): string
    {
        return preg_match(self::MAY_BE_ASCII, $text) === 1 ? strtr($text, self::table('ascii')) : $text;
    }

    /** One of the CHANGES, made. */
    public static function changed(string $text, int $change): string
    {
        return match ($change) {
            0 => self::ascii($text),
            1 => self::unmarked($text),
            default => strtr($text, self::LETTERS[$change - 2]),
        };
    }

    /** Without accents, Arabic vowels, the line that stretches a word, and signs without a width. */
    private static function unmarked(string $text): string
    {
        return preg_match(self::MAY_BE_MARKED, $text) === 1 ? strtr($text, self::table('unmarked')) : $text;
    }

    /** @return array<string, string> */
    private static function table(string $name): array
    {
        static $tables = null;
        return ($tables ??= require \dirname(__DIR__) . \DIRECTORY_SEPARATOR . 'src' . '/spellings.php')[$name];
    }
}
}

namespace Wiqa\Guard;

use Wiqa\Engine\Written;
use Wiqa\Finding;
use Wiqa\Visit;

if (!\class_exists('Wiqa\Guard\MassGuard', false)) {
/**
 * Mass assignment: the app saves the request as it came, so a visitor adds a field the form never had, role=admin, and it is
 * stored. A finding needs a field that decides what a user may do, written with the very value the request sent for it. A field
 * the app sets itself never fires, nor does an admin.
 */
final class MassGuard
{
    private const PRIVILEGED = [
        'role', 'roles', 'admin', 'isadmin', 'superuser', 'issuperuser', 'staff', 'isstaff', 'moderator', 'ismoderator', 'permission',
        'permissions', 'privileges', 'accesslevel', 'verified', 'isverified', 'emailverified', 'phoneverified', 'approved', 'isapproved',
        'balance', 'credit', 'credits', 'wallet', 'plan', 'tier', 'accounttype', 'usertype', 'subscription',
        'emailverifiedat', 'phoneverifiedat', // as Laravel names them
    ];
    private const MOST_DEPTH = 3;
    private const TRUE = ['1', 't', 'true'];
    private const FALSE = ['0', 'f', 'false'];

    /** @param array<int|string, mixed> $values bound to the statement: by place from 0, or by name */
    public static function check(string $sql, string $dialect, array $values): void
    {
        if (preg_match('/^\s*+(?:insert|replace|update)\b/i', $sql) !== 1) {
            return;
        }
        Visit::judge('fields', static function (Visit $visit) use ($sql, $dialect, $values): void {
            $rule = $visit->wiqa->options->massAssignment;
            $sent = $rule === 'off' || $visit->owner->admin ? [] : self::sent($visit);
            if ($sent === []) {
                return;
            }
            foreach (Written::by($sql, $dialect, $values) as [$column, $value]) {
                $name = self::plain($column);
                foreach ($sent[$name] ?? [] as $typed) {
                    if (self::same($typed, $value)) {
                        $finding = new Finding('mass-assignment', 'sql', $name);
                        $rule === 'block' ? $visit->handle($finding) : $visit->note($finding);
                        return;
                    }
                }
            }
        });
    }

    /** @return array<string, list<mixed>> */
    private static function sent(Visit $visit): array
    {
        return $visit->once('privileged', static function () use ($visit): array {
            $found = [];
            foreach ($visit->sent() as $facts) {
                foreach ([...$facts->bodies(), $facts->query] as $fields) {
                    self::collect($fields, 0, $found);
                }
            }
            return $found;
        });
    }

    /** @param array<string, list<mixed>> $found */
    private static function collect(mixed $node, int $depth, array &$found): void
    {
        if (!is_array($node) || $depth > self::MOST_DEPTH) {
            return;
        }
        foreach ($node as $name => $value) {
            if (is_string($name) && $value !== null && $value !== '' && in_array($plain = self::plain($name), self::PRIVILEGED, true)
                && !in_array($value, $found[$plain] ?? [], true)) {
                $found[$plain][] = $value;
            }
            self::collect($value, $depth + 1, $found);
        }
    }

    /** is_admin, isAdmin and "Is-Admin" are one name. */
    private static function plain(string $name): string
    {
        return str_replace(['_', '-', ' '], '', strtolower($name));
    }

    private static function same(mixed $typed, mixed $written): bool
    {
        if (is_array($typed)) {
            return is_string($written) && json_decode($written, true) == $typed;
        }
        $written = $written instanceof \DateTimeInterface ? $written->format('Y-m-d H:i:s') : $written;
        if (!is_scalar($typed) || (!is_scalar($written) && !$written instanceof \Stringable)) {
            return false;
        }
        return in_array(self::text($written), self::readings($typed), true) || (is_bool($written) && in_array(self::text($typed), self::readings($written), true));
    }

    /** @return list<string> */
    private static function readings(bool|int|float|string $value): array
    {
        return match (true) {
            $value === true, $value === 'on', $value === 'yes' => [...self::TRUE, (string) $value],
            $value === false => self::FALSE,
            default => [self::text($value)],
        };
    }

    private static function text(mixed $value): string
    {
        return is_bool($value) ? ($value ? 'true' : 'false') : strtolower(trim((string) $value));
    }
}
}

namespace Wiqa\Guard;

use Wiqa\Engine\Records;
use Wiqa\Engine\Records\Reader;
use Wiqa\Engine\Records\Record;
use Wiqa\Finding;
use Wiqa\Ids;
use Wiqa\Visit;

if (!\class_exists('Wiqa\Guard\OwnerGuard', false)) {
/**
 * Records of somebody else (IDOR). "UPDATE orders SET ... WHERE id = ?" names one order. When that id is one the visitor sent,
 * its owner is read first, on the same connection, and the statement runs only if the order is theirs. A statement that asks
 * about the owner itself (... AND user_id = ?) is the app doing the check, and is left alone. Nothing is judged by its number:
 * 1050, 1051, 1052 are fine when all three are yours.
 *
 * The app says who asks with Wiqa::setUser() and whose records are whose with Wiqa::ownedBy().
 */
final class OwnerGuard
{
    private const KIND = 'idor';
    private const RECORD_KEYS = ['_id', 'id', 'uuid', 'pk', 'rowid'];
    /** From so many values on whole numbers are written into the question: servers take only so many parameters. */
    private const MANY = 1_000;
    private const HOUR = 3_600;
    private const DAY = 86_400;
    private const ENOUGH_REQUESTS = 100;
    /** SQLSTATE of PostgreSQL, and of MySQL and SQL Server */
    private const NO_COLUMN = ['42703', '42S22'];
    /** SQLite and Oracle have no state for it. Neither repeats a value in this message. */
    private const SAYS_NO_COLUMN = '/^(?:SQLSTATE\[HY000\](?: \[\d+\])?: General error: \d+ )?(?:no such column:|(?:OCI\w+: )?ORA-00904:)/';

    /** @var array<string, OwnerRule> by table */
    private static array $rules = [];

    public static function declare(string $target, string $column, ?\Closure $sharedIf, bool $monitor): void
    {
        $rule = OwnerRule::for($target, $column, $sharedIf, $monitor);
        self::$rules[$rule->table] = $rule;
    }

    public static function forget(): void
    {
        self::$rules = [];
    }

    /** Some request says who asks: the app does call setUser(). */
    public static function noteUser(Visit $visit): void
    {
        if (self::$rules !== []) {
            $visit->wiqa->store->first('user known', self::DAY);
        }
    }

    /**
     * @param array<int|string, mixed> $values
     * @param callable(string, list<mixed>): iterable<array<string, mixed>> $ask
     */
    public static function check(string $sql, string $dialect, array $values, callable $ask): void
    {
        if (self::$rules === []) {
            return;
        }
        Visit::judge('owner', static function (Visit $visit) use ($sql, $dialect, $values, $ask): void {
            if (!$visit->owner->known) {
                self::countUnknown($visit);
            } elseif (!$visit->owner->admin) {
                foreach (self::$rules as $rule) {
                    if (stripos($sql, $rule->table) === false || $visit->wiqa->store->read($rule->mark())[0] > 0) {
                        continue;
                    }
                    foreach (Records::of($sql, $dialect, $rule->table) as $record) {
                        self::judge($visit, $rule, $record, $dialect, $values, $ask);
                    }
                }
            }
        });
    }

    /** @param array<int|string, mixed> $values */
    private static function judge(Visit $visit, OwnerRule $rule, Record $record, string $dialect, array $values, callable $ask): void
    {
        if (in_array($rule->column, $record->mentioned, true)) {
            self::judgeFilter($visit, $rule, $record, $values);
            return;
        }
        $keys = [...self::RECORD_KEYS, ...$rule->keys];
        $naming = array_filter($record->conditions, static fn (array $one): bool => in_array(Reader::plain($one[0]->name), $keys, true));
        // a condition every row must meet says it all; without one, each arm of an OR brings its own record
        $sure = array_filter($naming, static fn (array $one): bool => !$one[2]);
        $asked = [];
        foreach ($sure === [] ? $naming : [reset($sure)] as [$column, $written]) {
            $read = $column->cast === '' ? $column->name : "CAST($column->name AS $column->cast)";
            foreach ($written as $one) {
                $value = self::valueOf($one, $values);
                $cast = explode(Reader::CAST, $one, 2)[1] ?? '';
                $mark = "$rule->table $read $cast " . get_debug_type($value) . ' ' . (is_scalar($value) ? $value : '');
                if ($value !== null && !isset($visit->owner->judged[$mark]) && Ids::of($visit)->has($value)) {
                    $asked[$read][$mark] = [$value, $cast];
                }
            }
        }
        if ($asked !== []) {
            self::ask($visit, $rule, $record->table, reset($naming)[0]->name, $asked, $dialect, $ask);
        }
    }

    /**
     * WHERE user_id = ? with another user's id that the visitor sent. An arm of an OR says nothing for certain.
     *
     * @param array<int|string, mixed> $values
     */
    private static function judgeFilter(Visit $visit, OwnerRule $rule, Record $record, array $values): void
    {
        [$own, $named] = [false, false];
        foreach ($record->conditions as [$column, $written, $either]) {
            if ($either || Reader::plain($column->name) !== $rule->column) {
                continue;
            }
            foreach ($written as $one) {
                $value = self::valueOf($one, $values);
                $own = $own || $visit->owner->has($value);
                $named = $named || Ids::of($visit)->has($value);
            }
        }
        if ($named && !$own) {
            self::emit($visit, $rule, 'other-owner-filter');
        }
    }

    /** @param array<string, array<string, array{mixed, string}>> $asked the column as it is compared => what it is compared to */
    private static function ask(Visit $visit, OwnerRule $rule, string $table, string $like, array $asked, string $dialect, callable $ask): void
    {
        $all = array_merge(...array_map(array_values(...), array_values($asked)));
        $inline = count($all) > self::MANY && array_filter($all, static fn (array $one): bool => !self::isWhole($one[0])) === [];
        $conditions = [];
        foreach ($asked as $read => $some) {
            $marks = array_map(static function (array $one) use ($inline): string {
                $mark = $inline ? (string) (int) $one[0] : '?';
                return $one[1] === '' ? $mark : "CAST($mark AS $one[1])";
            }, array_values($some));
            $conditions[] = "$read IN (" . implode(', ', $marks) . ')';
        }
        $wanted = $rule->sharedIf === null ? self::quoted($rule->column, $like, $dialect) . ' AS wiqa_owner' : '*';
        try {
            $rows = Visit::quietly(static fn (): iterable => $ask(
                "SELECT $wanted FROM $table WHERE " . implode(' OR ', $conditions),
                $inline ? [] : array_column($all, 0),
            ));
        } catch (\Throwable $error) {
            self::failed($visit, $rule, $error);
            return;
        }
        foreach ($rows as $row) {
            $row = (array) $row;
            $owner = $row['wiqa_owner'] ?? $row[$rule->column] ?? null;
            if ($owner !== null && !$visit->owner->has($owner) && !Visit::quietly(static fn (): bool => $rule->isShared($row))) {
                self::emit($visit, $rule, 'other-owner');
            }
        }
        foreach ($asked as $some) {
            $visit->owner->judged += array_fill_keys(array_keys($some), true);
        }
    }

    /**
     * A server that says the column does not exist turns the rule off for a while: asking again would only break the app's
     * transaction. After anything else nobody knows whose record it is, so in block mode the statement does not run.
     */
    private static function failed(Visit $visit, OwnerRule $rule, \Throwable $error): void
    {
        $says = " ({$error->getMessage()})";
        if (self::isAboutColumn($error, $rule->column)) {
            if ($visit->wiqa->store->first($rule->mark(), self::HOUR)) {
                $visit->wiqa->say("wiqa: $rule->table has no column $rule->column$says, so ownedBy('$rule->table', '$rule->column') does nothing");
            }
            return;
        }
        if ($visit->blocks() && !$rule->monitor && !$visit->spares(self::KIND)) {
            throw $error;
        }
        $visit->wiqa->say("wiqa: the owner of $rule->table could not be read$says, so this statement ran unchecked");
    }

    /**
     * The error's own code says so. Its text alone does not: "invalid input syntax for type integer: \"user_id\"" repeats what a
     * visitor sent.
     */
    private static function isAboutColumn(\Throwable $error, string $column): bool
    {
        for ($cause = $error; $cause !== null; $cause = $cause->getPrevious()) {
            $state = match (true) {
                $cause instanceof \PDOException => $cause->errorInfo[0] ?? $cause->getCode(),
                method_exists($cause, 'getSQLState') => $cause->getSQLState(),
                default => '',
            };
            $text = $cause->getMessage();
            if ((in_array($state, self::NO_COLUMN, true) || preg_match(self::SAYS_NO_COLUMN, $text) === 1) && stripos($text, $column) !== false) {
                return true;
            }
        }
        return false;
    }

    private static function emit(Visit $visit, OwnerRule $rule, string $detail): void
    {
        $finding = new Finding(self::KIND, "sql.$rule->table", $detail);
        $rule->monitor ? $visit->note($finding) : $visit->handle($finding);
    }

    /** ownedBy() without setUser() protects nothing, and nothing else would show it. */
    private static function countUnknown(Visit $visit): void
    {
        $visit->derived('unknown user', static function () use ($visit): bool {
            $store = $visit->wiqa->store;
            if ($store->read('user known')[0] > 0 || $store->read('user unknown')[0] >= self::ENOUGH_REQUESTS) {
                return true;
            }
            $now = time();
            $times = $store->change('user unknown', static fn (array $entry): array => [$entry[0] + 1, $now, 0, $now + self::DAY])[0] ?? 0;
            if ($times === self::ENOUGH_REQUESTS) {
                $visit->wiqa->say('wiqa: ownedBy is set, but ' . self::ENOUGH_REQUESTS . ' requests used the database and none of them called '
                    . 'Wiqa::setUser($id), so no record has been checked. Call it where the app signs the user in (if these visitors had no account, all is well).');
            }
            return true;
        });
    }

    /** @param array<int|string, mixed> $values */
    private static function valueOf(string $written, array $values): mixed
    {
        $token = explode(Reader::CAST, $written, 2)[0];
        $text = substr($token, 1);
        $value = match ($token[0]) {
            'p' => $values[(int) $text] ?? null,
            'n' => $values[$text] ?? $values[substr($text, 1)] ?? null,
            default => str_ends_with($text, "'") ? str_replace("''", "'", substr($text, strpos($text, "'") + 1, -1)) : $text,
        };
        return $value instanceof \Stringable ? (string) $value : (is_int($value) || is_string($value) ? $value : null);
    }

    private static function isWhole(mixed $value): bool
    {
        return is_int($value) || (string) (int) $value === $value;
    }

    /** Written like the statement's own column: in quotes when it is, or when it has to be. */
    private static function quoted(string $name, string $like, string $dialect): string
    {
        [$open, $close] = match (true) {
            // to SQLite a "name" that is no column is a text, and every record would then be somebody else's
            $dialect === 'sqlite' => ['`', '`'],
            str_contains('"`', $like[0]) => [$like[0], $like[0]],
            $like[0] === '[' => ['[', ']'],
            preg_match('/^[a-z_][a-z0-9_]*$/D', $name) === 1 => ['', ''],
            $dialect === 'mysql' || $dialect === 'mariadb' => ['`', '`'],
            default => ['"', '"'],
        };
        return $open . $name . $close;
    }
}
}

namespace Wiqa\Reply;

if (!\class_exists('Wiqa\Reply\Reply', false)) {
/** The app's answer, as its framework is about to send it. */
final readonly class Reply
{
    /**
     * @param array<string, list<string>> $headers names in lower case
     * @param (\Closure(): string)|null $body null when it is not in memory
     * @param string|null $file the file on disk that is sent
     */
    public function __construct(public int $status, public array $headers = [], public ?\Closure $body = null, public ?string $file = null)
    {
    }
}
}

namespace Wiqa\Reply;

use Wiqa\Answer;
use Wiqa\Blocked;
use Wiqa\Door\Door;
use Wiqa\Door\Login;
use Wiqa\Finding;
use Wiqa\Guard\PathGuard;
use Wiqa\Visit;

if (!\class_exists('Wiqa\Reply\ReplyCheck', false)) {
/** What the answer says about the app: where it sends the visitor, which file it sends, what an error page shows, a failed login. */
final class ReplyCheck
{
    private const ERROR = 'حصل خطأ في السيرفر. / Something went wrong on our side.';
    private const MOST_BODY = 256_000;
    private const SESSION_COOKIE = '/sess|token|auth|jwt|sid|login|remember/i';
    private const DELETING = '/max-age=0|expires=thu, 01[ -]jan[ -]1970/i';
    private const LEAKS = [
        // "#0 /app/x.php(12): f()", "in /app/x.php on line 12", "in /app/x.php:12", {"file": "/app/x.php", "line": 12}; also in JSON or HTML
        'stack-frame' => '~#\d{1,4} (?:[A-Za-z]:)?[\\\\/][^\s"\'<>]{1,500}\.php\(\d+\)|\bin (?:<b>)?(?:[A-Za-z]:)?[\\\\/][^\s"\'<>]{1,500}\.php(?:</b>)?(?: on line (?:<b>)?|:)\d+'
            . '|"file":\s*"(?:[A-Za-z]:)?[\\\\/][^"]{1,500}\.php",\s*"line":\s*\d~',
        'database-error' => '~SQLSTATE\[|PDOException|Illuminate\\\\{1,2}Database\\\\{1,2}QueryException|Doctrine\\\\{1,2}DBAL\\\\{1,2}Exception|mysqli_sql_exception'
            . '|You have an error in your SQL syntax|syntax error at or near|\bORA-\d{5}|unrecognized token: ~',
    ];

    public static function run(Visit $visit, Reply $reply): void
    {
        self::login($visit, $reply->status);
        if ($visit->blocked() !== null || $visit->answer !== null) {
            return; // the app's answer is not sent
        }
        $finding = Redirect::judge($visit, $reply->headers['location'][0] ?? '');
        if ($finding !== null) {
            $visit->collect($finding);
        }
        if ($reply->file !== null) {
            try {
                PathGuard::check($reply->file);
            } catch (Blocked) {
                return; // blocked() tells
            }
        }
        if ($reply->status >= 500 && $reply->body !== null) {
            self::errorPage($visit, substr(($reply->body)(), 0, self::MOST_BODY));
        }
        foreach (self::risky($reply->headers, $visit->facts->https) as $detail) {
            $visit->notice(new Finding('misconfig', $visit->facts->path, $detail));
        }
    }

    private static function login(Visit $visit, int $status): void
    {
        Door::countLogin($visit, $visit->signedIn ?? match (true) {
            in_array($status, Login::FAILED, true) => false,
            $status >= 200 && $status < 300 => true,
            default => null,
        }, $visit->signedIn === null && in_array($status, Login::FORM_MISTAKE, true));
    }

    private static function errorPage(Visit $visit, string $body): void
    {
        foreach (self::LEAKS as $detail => $pattern) {
            if (preg_match($pattern, $body) === 0) {
                continue;
            }
            $finding = new Finding('error-leak', $visit->facts->path, $detail);
            $visit->note($finding);
            if ($visit->blocks() && $visit->wiqa->options->hideErrors && !$visit->spares($finding->kind)) {
                $visit->answer = Answer::json(500, ['detail' => self::ERROR, 'error' => 'server_error', 'reference' => $visit->reference()]);
            }
            return;
        }
    }

    /**
     * @param array<string, list<string>> $headers
     * @return iterable<string>
     */
    private static function risky(array $headers, bool $https): iterable
    {
        $origin = trim($headers['access-control-allow-origin'][0] ?? '');
        if (($origin === '*' || $origin === 'null') && strtolower(trim($headers['access-control-allow-credentials'][0] ?? '')) === 'true') {
            yield "cors-credentials-$origin";
        }
        foreach ($headers['set-cookie'] ?? [] as $cookie) {
            $parts = array_map(trim(...), explode(';', $cookie));
            $name = explode('=', $parts[0], 2)[0];
            if (preg_match(self::SESSION_COOKIE, $name) !== 1 || preg_match('/csrf|xsrf/i', $name) === 1 || preg_match(self::DELETING, $cookie) === 1) {
                continue;
            }
            $attributes = array_map(static fn (string $part): string => strtolower(explode('=', $part, 2)[0]), array_slice($parts, 1));
            if (!in_array('httponly', $attributes, true)) {
                yield "cookie-without-httponly:$name";
            }
            if ($https && !in_array('secure', $attributes, true)) {
                yield "cookie-without-secure:$name";
            }
        }
    }
}
}

namespace Wiqa\Door;

use Wiqa\Facts;
use Wiqa\Inputs;

if (!\class_exists('Wiqa\Door\Login', false)) {
/** Is this request a try to log in, and with which accounts? */
final class Login
{
    /** A form error is a failed login too: Laravel answers 422 to a wrong password. */
    public const FAILED = [400, 401, 403, 422];
    /** Also what a form says about a mistake in any other field. */
    public const FORM_MISTAKE = [400, 422];
    /** What a second step asks for, by its name or by its look: whoever guesses it sends the same password each time. */
    private const CODE = '/code|token|otp|pin|answer|secret|2fa|mfa/i';
    private const ONCE = '/(?:otp|pin|passcode)$/iD';
    private const SHORTEST_PASSWORD = 4;
    private const SHORT_NUMBER = '/^\s*+\d{4,8}\s*+$/D';
    /** Numbers people correct in a form, which no app asks for as a secret. */
    private const PLAIN = '/(?:zip|(?:zip|post|postal|country|area|city)[ _-]?code|price|amount|quantity|qty|phone|mobile|tel|fax'
        . '|street|building|floor|apartment|house)(?:[ _-]?(?:number|no))?$/iD';
    private const ACCOUNT = '/^(e?-?mail|user(_?name)?|login|phone|mobile|account|identifier|national_?id)$/iD';
    private const LONGEST_ACCOUNT = 200;
    /** From so many different ones on a request names no account but tries to hide one. */
    private const MOST_ACCOUNTS = 8;
    private const HIDDEN = '*';
    private const MOST_VARIABLES = 8;

    /**
     * Every account the request names, in lower case: nobody knows which of the fields the app reads.
     *
     * @return list<string>|null none when a password came without one, null when this is no login
     */
    public static function accounts(Facts $facts): ?array
    {
        [$accounts, $tried] = [[], false];
        foreach ($facts->bodies() as $body) {
            foreach (is_array($body) ? self::fields($body, 2, 0) : [] as [$name, $value]) {
                $tried = $tried || ($value !== null && $value !== '' && preg_match(Inputs::SECRET_NAME, $name) === 1);
                if ((is_string($value) || is_int($value)) && trim((string) $value) !== '' && preg_match(self::ACCOUNT, $name) === 1) {
                    $accounts[] = substr(strtolower(trim((string) $value)), 0, self::LONGEST_ACCOUNT);
                }
            }
        }
        $accounts = array_values(array_unique($accounts));
        return $tried ? (count($accounts) > self::MOST_ACCOUNTS ? [self::HIDDEN] : $accounts) : null;
    }

    /**
     * The passwords a request holds. Codes that are used once are none: a fast hash is enough for them.
     *
     * @param list<Facts> $sent
     * @return list<string>
     */
    public static function passwords(array $sent): array
    {
        $passwords = [];
        foreach ($sent as $facts) {
            foreach ($facts->bodies() as $body) {
                foreach (is_array($body) ? self::fields($body, 2, 0) : [] as [$name, $value]) {
                    if (is_string($value) && strlen($value) >= self::SHORTEST_PASSWORD && preg_match(Inputs::SECRET_NAME, $name) === 1 && preg_match(self::ONCE, $name) !== 1) {
                        $passwords[] = $value;
                    }
                }
            }
        }
        return array_values(array_unique($passwords));
    }

    /**
     * A mark of the secrets the request tries, or '' when it names no account. For the same account after a form mistake they
     * are no new guess. Two bytes of a hash: enough to tell guesses apart, too little to learn the password from.
     *
     * @param list<string> $accounts
     * @param string $key without it an attacker could choose guesses that share a mark
     */
    public static function mark(Facts $facts, array $accounts, string $key): string
    {
        if ($accounts === [] || $accounts === [self::HIDDEN] || $key === '') {
            return '';
        }
        $tried = [];
        foreach ($facts->bodies() as $body) {
            foreach (is_array($body) ? self::fields($body, 2, 0) : [] as [$name, $value]) {
                if (preg_match(Inputs::SECRET_NAME, $name) === 1 || (preg_match(self::PLAIN, $name) !== 1 && (preg_match(self::CODE, $name) === 1
                    || ((is_string($value) || is_int($value)) && preg_match(self::SHORT_NUMBER, (string) $value) === 1)))) {
                    $tried[] = [$name, $value];
                }
            }
        }
        return substr(hash_hmac('sha256', serialize($tried), $key), 0, 4);
    }

    /**
     * Login forms are often one level down, {user: {email, password}}, or in the variables of a GraphQL query.
     *
     * @param array<mixed> $node
     * @return iterable<array{string, mixed}>
     */
    private static function fields(array $node, int $levels, int $depth): iterable
    {
        foreach ($node as $name => $value) {
            yield [(string) $name, $value];
            if ($levels > 0 && is_array($value)) {
                yield from self::fields($value, $name === 'variables' && $depth < self::MOST_VARIABLES ? $levels : $levels - 1, $depth + 1);
            }
        }
    }
}
}

namespace Wiqa\Reply;

use Wiqa\Finding;
use Wiqa\Inputs;
use Wiqa\Visit;

if (!\class_exists('Wiqa\Reply\Redirect', false)) {
/**
 * Open redirect: the app sends the visitor to another site that the request chose. A link to the real site then lands the
 * victim on a copy of it. The address is read the way a browser reads it, so //evil.com, /\evil.com, https:/\evil.com and
 * https://bank.com@evil.com all lead to evil.com. Redirects the app builds itself are never reported.
 */
final class Redirect
{
    private const KIND = 'open-redirect';
    private const SCRIPT = ['javascript', 'data', 'vbscript'];
    private const WEB = ['http', 'https', 'ws', 'wss', 'ftp'];
    private const SHORTEST_HOST = 3;

    public static function judge(Visit $visit, string $location): ?Finding
    {
        [$scheme, $host] = self::target(self::asBrowser($location));
        if ($scheme !== '' && in_array($scheme, self::SCRIPT, true)) {
            return self::typed($visit, "$scheme:") ? new Finding(self::KIND, 'response', 'script-scheme') : null;
        }
        if (strlen($host) < self::SHORTEST_HOST || self::isOwn($visit, $host)) {
            return null;
        }
        return self::typed($visit, $host) && !self::cameFrom($visit, $host) ? new Finding(self::KIND, 'response', 'other-site') : null;
    }

    /**
     * Is it only the page the visitor came from? Back to a login provider or a search page is no trap: nobody else can choose
     * that header for a visitor. What the address or the form names as well is still judged.
     */
    private static function cameFrom(Visit $visit, string $host): bool
    {
        $headers = $visit->facts->headers;
        $name = (string) preg_replace('/:\d+$/', '', $host);
        if (!str_contains(self::asBrowser($headers['referer'] ?? ''), $name)) {
            return false;
        }
        unset($headers['referer']);
        $inputs = Inputs::of($visit->facts->withHeaders($headers));
        foreach ([$inputs->strings(), $inputs->long(PHP_INT_MAX)] as $some) {
            foreach ($some as $text) {
                if (str_contains(self::asBrowser($text), $name)) {
                    return false;
                }
            }
        }
        return true;
    }

    /** What browsers drop from an address, and "\" read as "/". */
    private static function asBrowser(string $text): string
    {
        return strtolower(strtr(trim(str_replace(["\t", "\n", "\r"], '', $text), "\0..\x20"), '\\', '/'));
    }

    /** @return array{string, string} the scheme and the host with its port, '' for what is not there */
    private static function target(string $address): array
    {
        $scheme = preg_match('/^([a-z][a-z0-9+.\-]*):/', $address, $found) === 1 ? $found[1] : '';
        if ($scheme !== '' && !in_array($scheme, self::WEB, true)) {
            return [$scheme, ''];
        }
        $rest = $scheme === '' ? $address : substr($address, strlen($scheme) + 1);
        $slashes = strspn($rest, '/');
        if ($scheme === '' && $slashes < 2) {
            return ['', '']; // a path on this site
        }
        $place = substr($rest, $slashes, strcspn($rest, '/?#', $slashes));
        $at = strrpos($place, '@');
        return [$scheme, rtrim($at === false ? $place : substr($place, $at + 1), '.')];
    }

    private static function isOwn(Visit $visit, string $host): bool
    {
        $name = (string) preg_replace('/:\d*$/', '', $host);
        foreach (['host', 'x-forwarded-host'] as $header) {
            $own = strtolower(trim(explode(',', $visit->facts->headers[$header] ?? '')[0]));
            if ($own !== '' && ($own === $host || preg_replace('/:\d*$/', '', $own) === $name)) {
                return true;
            }
        }
        foreach ($visit->wiqa->options->redirectHosts as $allowed) {
            if ($name === ltrim($allowed, '.') || $host === $allowed || ($allowed[0] === '.' && str_ends_with($name, $allowed))) {
                return true;
            }
        }
        return false;
    }

    private static function typed(Visit $visit, string $part): bool
    {
        $part = (string) preg_replace('/:\d+$/', '', $part);
        return $visit->derived("redirect $part", static function (array $texts) use ($visit, $part): bool {
            foreach ([$texts, $visit->inputs()->long(PHP_INT_MAX)] as $some) {
                foreach ($some as $text) {
                    if (str_contains(self::asBrowser($text), $part)) {
                        return true;
                    }
                }
            }
            return false;
        });
    }
}
}
