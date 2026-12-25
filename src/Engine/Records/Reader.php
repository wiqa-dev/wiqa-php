<?php

declare(strict_types=1);

namespace Wiqa\Engine\Records;

use Wiqa\Engine\Tokens;

/** The words and signs of a statement without its blanks and comments, and the small things that are read from them. */
final class Reader
{
    /** Words that end a WHERE. */
    public const AFTER_WHERE = ['order', 'group', 'limit', 'returning', 'for', 'having', 'offset', 'union', 'intersect', 'except', 'window', 'fetch', 'on'];
    /** Words that cannot be a table's alias. */
    public const NOT_ALIAS = ['where', 'set', 'join', 'inner', 'left', 'right', 'full', 'cross', 'natural', 'using', 'tablesample', 'index', 'use', 'force',
        'ignore', 'partition'];
    /** Parentheses inside parentheses that are read; deeper ones, which nobody writes, give nothing. */
    public const MOST_LEVELS = 64;
    /** Between a value or a column and the type it is cast to. */
    public const CAST = "\x1F";
    private const NO_TYPE = ['and', 'or', 'xor', 'in', 'between', 'is', 'not', 'like'];
    private const LONGEST_TYPE = 3;

    public readonly int $count;
    /** @var list<string> */
    private array $texts = [];
    /** @var list<string> in lower case, '' for what is no word and no sign */
    private array $words = [];
    /** @var list<int> where each starts in the statement */
    private array $starts = [];
    private string $kinds = '';
    /** @var array<int, int> for each token, how many positional parameters stand before it */
    private array $ordinals = [];
    /** @var array<int, int> for each "(" that is closed, where */
    private array $closing = [];

    public function __construct(private readonly string $sql, string $dialect)
    {
        $tokens = Tokens::read($sql, $dialect);
        for ($i = 0, $seen = 0; $i < $tokens->count; $i++) {
            $kind = $tokens->kinds[$i];
            if ($kind === Tokens::BLANK || $kind === Tokens::COMMENT) {
                continue;
            }
            $text = $tokens->text($i);
            if ($kind === Tokens::SIGN && ($text === '*/' || str_starts_with($text, '/*'))) {
                continue; // the marks around what only MySQL runs
            }
            $this->ordinals[] = $seen;
            $seen += $kind === Tokens::PARAMETER && ($text === '?' || $text === '%s') ? 1 : 0;
            $this->texts[] = $text;
            $this->words[] = $kind === Tokens::WORD || $kind === Tokens::SIGN ? strtolower($text) : '';
            $this->starts[] = $tokens->starts[$i];
            $this->kinds .= $kind;
        }
        while ($this->texts !== [] && end($this->words) === ';') {
            array_pop($this->texts);
            array_pop($this->words);
        }
        $this->count = count($this->texts);
        $this->pair();
    }

    /** Is this more than one statement? */
    public function several(): bool
    {
        return in_array(';', $this->words, true);
    }

    public function text(int $i): string
    {
        return $this->texts[$i] ?? '';
    }

    public function is(int $i, string $word): bool
    {
        return ($this->words[$i] ?? '') === $word;
    }

    /** @param list<string> $words */
    public function isAny(int $i, array $words): bool
    {
        return in_array($this->words[$i] ?? '', $words, true);
    }

    public function isName(int $i): bool
    {
        return $this->isKind($i, Tokens::WORD) || $this->isKind($i, Tokens::QUOTED_NAME);
    }

    public function isKind(int $i, string $kind): bool
    {
        return $i >= 0 && $i < $this->count && $this->kinds[$i] === $kind;
    }

    public function closes(int $open): ?int
    {
        return $this->closing[$open] ?? null;
    }

    public function opens(int $close): ?int
    {
        $open = array_search($close, $this->closing, true);
        return $open === false ? null : $open;
    }

    /** The statement as written, from one token up to another. */
    public function between(int $from, int $to): string
    {
        return substr($this->sql, $this->starts[$from], $this->starts[$to] - $this->starts[$from]);
    }

    public function written(int $from, int $to): string
    {
        return implode('', array_slice($this->texts, $from, max(0, $to - $from)));
    }

    /**
     * a.b.c starting at $i.
     *
     * @return array{int, int}|null the position after it, and its last part
     */
    public function name(int $i): ?array
    {
        if (!$this->isName($i)) {
            return null;
        }
        while ($this->is($i + 1, '.') && $this->isName($i + 2)) {
            $i += 2;
        }
        return [$i + 1, $i];
    }

    /** @return array{int, Column}|null */
    public function column(int $i): ?array
    {
        [$next, $last] = $this->name($i) ?? [0, 0];
        return $next === 0 ? null : [$next, new Column($last > $i ? self::plain($this->text($last - 2)) : null, $this->text($last))];
    }

    /**
     * A column, also as CAST(column AS type) or column::type.
     *
     * @return array{int, Column}|null
     */
    public function columnRead(int $i): ?array
    {
        if ($this->is($i, 'cast') && $this->is($i + 1, '(')) {
            [$next, $column] = $this->column($i + 2) ?? [0, null];
            [$end, $cast] = $column !== null && $this->is($next, 'as') ? $this->type($next + 1) ?? [0, ''] : [0, ''];
            return $end > 0 && $this->is($end, ')') ? [$end + 1, $column->as($cast)] : null;
        }
        [$next, $column] = $this->column($i) ?? [0, null];
        if ($column === null || !$this->is($next, ':')) {
            return $column === null ? null : [$next, $column];
        }
        if ($this->is($next + 1, ':')) {
            [$end, $cast] = $this->type($next + 2) ?? [0, ''];
            return $end === 0 ? null : [$end, $column->as($cast)];
        }
        // "::text" is read as ":" and the parameter ":text"
        if (!$this->isKind($next + 1, Tokens::PARAMETER) || $this->text($next + 1)[0] !== ':') {
            return null;
        }
        $first = substr($this->text($next + 1), 1);
        $more = $this->type($next + 2);
        if ($more !== null) {
            return [$more[0], $column->as("$first $more[1]")];
        }
        if (!$this->is($next + 2, '(')) {
            return [$next + 2, $column->as($first)];
        }
        $close = $this->numbersUntil($next + 2);
        return $close === null ? null : [$close + 1, $column->as($first . $this->written($next + 2, $close + 1))];
    }

    /**
     * A value, also as CAST(value AS type): the type then follows it.
     *
     * @return array{int, string}|null p<index> positional parameter, n<token> named parameter, l<text> literal as written
     */
    public function valueRead(int $i): ?array
    {
        if (!$this->is($i, 'cast') || !$this->is($i + 1, '(')) {
            $value = $this->value($i);
            return $value === null ? null : [$i + 1, $value];
        }
        $value = $this->value($i + 2);
        if ($value === null) {
            return null;
        }
        // CAST($1::text AS integer): "::text" is read as ":" and the parameter ":text"
        $cast = $this->is($i + 3, ':') && ($this->isKind($i + 4, Tokens::PARAMETER) || $this->is($i + 4, ':'));
        $after = $cast ? $this->atTop($i + 5, $i + 12, ['as']) : $i + 3;
        if ($after === null || !$this->is($after, 'as')) {
            return null;
        }
        [$end, $type] = $this->type($after + 1) ?? [0, ''];
        return $end > 0 && $this->is($end, ')') ? [$end + 1, $value . self::CAST . $type] : null;
    }

    public function value(int $i): ?string
    {
        if ($i >= $this->count) {
            return null;
        }
        $text = $this->texts[$i];
        switch ($this->kinds[$i]) {
            case Tokens::PARAMETER:
                if ($text === '?' || $text === '%s') {
                    return 'p' . $this->ordinals[$i];
                }
                if ($text[0] !== '$') {
                    return "n$text";
                }
                $number = substr($text, 1);
                return strlen($number) < 19 && ctype_digit($number) && (int) $number > 0 ? 'p' . ((int) $number - 1) : null;
            case Tokens::NUMBER:
                return "l$text";
            case Tokens::STRING:
                return strpbrk($text, "\n\t\\\x1F") === false ? "l$text" : null;
            default:
                return null;
        }
    }

    /**
     * The first of these words from $from up to $to that stands outside parentheses.
     *
     * @param list<string> $words
     */
    public function atTop(int $from, int $to, array $words): ?int
    {
        $depth = 0;
        for ($i = $from, $to = min($to, $this->count); $i < $to; $i++) {
            $word = $this->words[$i];
            $depth += $word === '(' ? 1 : ($word === ')' ? -1 : 0);
            if ($depth === 0 && $word !== '' && in_array($word, $words, true)) {
                return $i;
            }
        }
        return null;
    }

    public function deepest(int $from, int $to): int
    {
        [$depth, $most] = [0, 0];
        for ($i = $from; $i < $to; $i++) {
            $depth = $this->is($i, '(') ? $depth + 1 : ($this->is($i, ')') ? max(0, $depth - 1) : $depth);
            $most = max($most, $depth);
        }
        return $most;
    }

    public static function plain(string $name): string
    {
        $name = trim($name, '"`[]');
        return function_exists('mb_strtolower') && preg_match('/[\x80-\xFF]/', $name) !== 0 ? mb_strtolower($name, 'UTF-8') : strtolower($name);
    }

    /**
     * The type written from $i on: text, varchar(20), double precision.
     *
     * @return array{int, string}|null the position after it, and the type as written
     */
    private function type(int $i): ?array
    {
        $next = $i;
        while ($next < $i + self::LONGEST_TYPE && $this->isKind($next, Tokens::WORD) && !$this->isAny($next, self::NO_TYPE)) {
            $next++;
        }
        if ($next === $i) {
            return null;
        }
        $written = implode(' ', array_slice($this->texts, $i, $next - $i));
        if (!$this->is($next, '(')) {
            return [$next, $written];
        }
        $close = $this->numbersUntil($next);
        return $close === null ? null : [$close + 1, $written . $this->written($next, $close + 1)];
    }

    /** The end of "(10, 2)". */
    private function numbersUntil(int $open): ?int
    {
        $close = $this->closes($open);
        if ($close === null || $close > $open + 4) {
            return null;
        }
        for ($i = $open + 1; $i < $close; $i++) {
            if (!$this->is($i, ',') && $this->kinds[$i] !== Tokens::NUMBER) {
                return null;
            }
        }
        return $close;
    }

    private function pair(): void
    {
        $open = [];
        foreach ($this->words as $i => $word) {
            if ($word === '(') {
                $open[] = $i;
            } elseif ($word === ')' && $open !== []) {
                $this->closing[array_pop($open)] = $i;
            }
        }
    }
}
