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
