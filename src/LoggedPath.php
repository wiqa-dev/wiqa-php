<?php

declare(strict_types=1);

namespace Wiqa;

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
