<?php

declare(strict_types=1);

namespace Wiqa;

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

    /** @var list<string> */
    private array $texts = [];
    /** @var array<string, true> */
    private array $known = [];
    private int $bytes = 0;
    private ?Places $places = null;

    /** @param mixed $rows a value, a row in any form a driver gives it, or many */
    public function add(mixed $rows, int $depth = 0): void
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
                    $this->add($value, $depth + 1);
                }
            }
        }
    }

    public function count(): int
    {
        return count($this->texts);
    }

    /**
     * @param int $longest longer ones cannot be in what is judged
     * @return list<string>
     */
    public function texts(int $longest): array
    {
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
