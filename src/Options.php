<?php

declare(strict_types=1);

namespace Wiqa;

/** The settings, checked once at start. */
final readonly class Options
{
    public const MODES = ['monitor', 'block'];
    private const BLOCK_MESSAGE = 'تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons.';
    private const NAMES = ['mode', 'blockMessage', 'onFinding'];

    public function __construct(
        public string $mode = 'monitor',
        public string $blockMessage = self::BLOCK_MESSAGE,
        public ?\Closure $onFinding = null,
    ) {
        if (!in_array($mode, self::MODES, true)) {
            throw new \InvalidArgumentException('mode must be one of ' . implode(', ', self::MODES) . ", got '$mode'");
        }
    }

    /**
     * @param array<string, mixed> $options
     * @param callable(string): mixed $warn told about a name that does nothing, which would leave its protection off
     */
    public static function from(array $options, callable $warn): self
    {
        foreach (array_diff(array_keys($options), self::NAMES) as $name) {
            $warn("wiqa: there is no option '$name', so it does nothing." . self::meant((string) $name));
        }
        $onFinding = $options['onFinding'] ?? null;
        return new self(
            (string) ($options['mode'] ?? 'monitor'),
            (string) ($options['blockMessage'] ?? self::BLOCK_MESSAGE),
            $onFinding === null ? null : \Closure::fromCallable($onFinding),
        );
    }

    private static function meant(string $name): string
    {
        $letters = static fn (string $text): string => (string) preg_replace('/[^a-z]/', '', strtolower($text));
        foreach (self::NAMES as $known) {
            if ($letters($known) === $letters($name)) {
                return " Did you mean '$known'?";
            }
        }
        return '';
    }
}
