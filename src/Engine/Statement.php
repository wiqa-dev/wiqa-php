<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/** One statement, and what each user text in it does to its structure. */
final class Statement
{
    /** Words the grammar never lets stand before a subtraction, so a minus after one starts a value. */
    private const BEFORE_VALUE = [
        'limit' => 1, 'offset' => 1, 'between' => 1, 'and' => 1, 'or' => 1, 'not' => 1, 'where' => 1, 'having' => 1, 'on' => 1,
        'when' => 1, 'then' => 1, 'else' => 1, 'select' => 1, 'by' => 1, 'like' => 1, 'is' => 1, 'interval' => 1,
    ];
    /** Steps one statement may cost. Over it, it is refused (TooMuch). */
    private const MOST_WORK = 2_000_000;
    private const PLACE = 4;
    /** Texts up to this long are looked for by PHP itself. Longer ones by their head, so that text like "aaaa..." is not slow. */
    private const SHORT = 32;
    private const HEAD = 16;
    /** Steps spent on places where a long text only seems to start, before it is looked for in linear time. */
    private const WASTED = 100_000;

    private ?Tokens $tokens = null;
    private Lists|false|null $lists = null;
    /** @var list<int>|null */
    private ?array $solid = null;
    private int $work = 0;

    /** @param string $searched the statement as the user texts are looked for in it: the same, or in lower case */
    public function __construct(private readonly string $sql, private readonly string $searched, private readonly string $dialect)
    {
    }

    public function spend(int $steps): void
    {
        $this->work += $steps;
        if ($this->work > self::MOST_WORK) {
            throw new TooMuch('too many places');
        }
    }

    /** Does a text change the structure anywhere? $at is its first place in the statement. */
    public function changedBy(string $user, int $at): bool
    {
        $length = strlen($user);
        for ($place = $at; $place !== false; $place = $this->find($user, $next)) {
            $inside = $this->enclosedUntil($place, $length);
            if ($inside === 0 && !$this->benign($user, $place)) {
                return true;
            }
            // every place up to the last one inside the same string is inside it too
            $next = max($place + 1, $inside - $length);
        }
        return false;
    }

    /** The end of the string, quoted name or comment that holds the whole text at $start, or 0. */
    public function enclosedUntil(int $start, int $length): int
    {
        $this->spend(self::PLACE);
        $tokens = $this->tokens();
        $first = $tokens->reaching($start);
        $end = $tokens->starts[$first + 1];
        $kind = $tokens->kinds[$first];
        $holds = $kind === Tokens::STRING || $kind === Tokens::QUOTED_NAME || $kind === Tokens::COMMENT;
        return $holds && $start > $tokens->starts[$first] && $start + $length < $end ? $end : 0;
    }

    /** For a text that no string, quoted name or comment holds whole: is it one number, one word or a list in its place? */
    public function benign(string $user, int $start): bool
    {
        $tokens = $this->tokens();
        $first = $tokens->reaching($start);
        $end = $start + strlen($user);
        if ($this->negativeNumber($first, $start, $end) || (str_contains($user, ',') && $this->isList($first, $end))) {
            return true;
        }
        $only = null;
        for ($i = $first; $i < $tokens->count && $tokens->starts[$i] < $end; $i++) {
            if ($tokens->kinds[$i] !== Tokens::BLANK) {
                if ($only !== null) {
                    return false;
                }
                $only = $i;
            }
        }
        return match ($only === null ? null : $tokens->kinds[$only]) {
            Tokens::NUMBER, Tokens::WORD => true,
            // "order" within :order_id or %(order_id)s: the name the app gave the place of a value
            Tokens::PARAMETER => $start > $tokens->starts[$only] && Text::wordEnd($user, 0) === strlen($user),
            // a whole quoted name ("a-b", as regtype prints it) is one name, like a bare word
            Tokens::QUOTED_NAME => $start === $tokens->starts[$only] && $end === $tokens->starts[$only + 1] && $end - $start > 2,
            default => false,
        };
    }

    /** The next place of a text at or after a byte. */
    public function find(string $user, int $from): int|false
    {
        $length = strlen($user);
        $n = strlen($this->searched);
        if ($from + $length > $n) {
            return false;
        }
        if ($length <= self::SHORT) {
            return strpos($this->searched, $user, $from);
        }
        $head = substr($user, 0, self::HEAD);
        $wasted = 0;
        while (($place = strpos($this->searched, $head, $from)) !== false && $place + $length <= $n) {
            if (substr_compare($this->searched, $user, $place, $length) === 0) {
                return $place;
            }
            $from = $place + 1;
            $wasted += 1 + ($length >> 10);
            if ($wasted > self::WASTED) {
                return $this->findLinear($user, $from);
            }
        }
        return false;
    }

    /** Knuth, Morris and Pratt: never goes back in the statement, whatever the two texts repeat. */
    private function findLinear(string $user, int $from): int|false
    {
        $length = strlen($user);
        $n = strlen($this->searched);
        $this->spend(($length + $n - $from) >> 2);
        $fail = [0];
        for ($i = 1, $k = 0; $i < $length; $i++) {
            while ($k > 0 && $user[$i] !== $user[$k]) {
                $k = $fail[$k - 1];
            }
            $fail[] = $user[$i] === $user[$k] ? ++$k : $k;
        }
        for ($i = $from, $k = 0; $i < $n; $i++) {
            while ($k > 0 && $this->searched[$i] !== $user[$k]) {
                $k = $fail[$k - 1];
            }
            if ($this->searched[$i] === $user[$k] && ++$k === $length) {
                return $i + 1 - $length;
            }
        }
        return false;
    }

    private function tokens(): Tokens
    {
        return $this->tokens ??= Tokens::read($this->sql, $this->dialect);
    }

    private function isList(int $first, int $end): bool
    {
        $this->lists ??= Lists::of($this->tokens()) ?? false;
        return $this->lists !== false && $this->lists->holds($first, $end);
    }

    /**
     * "id = -5", "IN (1, -5)", "BETWEEN -5 AND 5", "LIMIT -1": a negative number where the statement expects a value. After
     * anything else the minus would be a subtraction, which does change the statement ("price -5").
     */
    private function negativeNumber(int $first, int $start, int $end): bool
    {
        $tokens = $this->tokens();
        if ($tokens->starts[$first] !== $start || $this->sql[$start] !== '-' || $tokens->kinds[$first] !== Tokens::SIGN
            || ($tokens->kinds[$first + 1] ?? '') !== Tokens::NUMBER || $tokens->starts[$first + 2] !== $end) {
            return false;
        }
        $before = $this->solidBefore($first);
        if ($before < 0) {
            return false;
        }
        $text = $tokens->text($before);
        return match ($tokens->kinds[$before]) {
            Tokens::SIGN => in_array($text, ['=', '<', '>', ',', '('], true),
            Tokens::WORD => isset(self::BEFORE_VALUE[strtolower($text)]),
            default => false,
        };
    }

    /** The last token before one that is neither a blank nor a comment, or -1. */
    private function solidBefore(int $index): int
    {
        if ($this->solid === null) {
            $this->solid = [];
            $last = -1;
            foreach (str_split($this->tokens()->kinds) as $i => $kind) {
                $this->solid[] = $last;
                $last = $kind === Tokens::BLANK || $kind === Tokens::COMMENT ? $last : $i;
            }
        }
        return $this->solid[$index];
    }
}
