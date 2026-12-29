<?php

declare(strict_types=1);

namespace Wiqa;

use Wiqa\Door\CrossSite;
use Wiqa\Door\HtmlFields;
use Wiqa\Guard\HostGuard;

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
        $this->stateDir = $stateDir ?? sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'wiqa-' . substr(hash('sha256', __DIR__), 0, 16);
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
