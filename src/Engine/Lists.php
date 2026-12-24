<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/**
 * "1,2,3" inside IN (...), and "price,name desc" or "2,1" after ORDER BY, GROUP BY or SELECT: a list of numbers or plain
 * column names where the statement already holds such a list. One of them alone passes there too, and several say no more.
 * In IN only numbers do: "id IN (1,id)" is true for every row.
 *
 * Worked out once for every token of a statement, since many values may each stand in it many times.
 */
final class Lists
{
    private const IN = 'i';
    private const COLUMNS = 'c';
    private const NOTHING = '-';

    /** Words that end the way back to the word a list belongs to: tables, new values and conditions are other lists. */
    private const NO_LIST = [
        'from' => 1, 'join' => 1, 'set' => 1, 'values' => 1, 'into' => 1, 'update' => 1, 'using' => 1, 'on' => 1, 'table' => 1,
        'where' => 1, 'and' => 1, 'or' => 1, 'not' => 1, 'limit' => 1, 'offset' => 1, 'having' => 1, 'returning' => 1, 'in' => 1,
        'like' => 1, 'between' => 1, 'case' => 1, 'when' => 1, 'then' => 1, 'else' => 1, 'union' => 1, 'with' => 1, 'as' => 1,
        'interval' => 1, 'call' => 1, 'exec' => 1, 'execute' => 1, 'is' => 1,
    ];
    /** A list in a longer statement is not looked for: what stands there is judged as text that is none. */
    private const MOST = 250_000;

    /** @var string the list a value that starts at each token stands in */
    private string $within = self::NOTHING;
    /** @var list<int> where a list that starts at each token stops reading like one */
    private array $fails = [];
    /** @var list<int> how many commas stand before each token */
    private array $commas = [0];
    /** @var list<int> */
    private array $words = [0];
    /** @var list<int> the last token before each one that is no blank, or -1 */
    private array $solid = [-1];

    private function __construct(private readonly Tokens $tokens)
    {
    }

    public static function of(Tokens $tokens): ?self
    {
        if ($tokens->count > self::MOST) {
            return null;
        }
        $lists = new self($tokens);
        $lists->forwards();
        $lists->backwards();
        return $lists;
    }

    /** Is the text from the token $first to the byte $end such a list, in a place that holds one? */
    public function holds(int $first, int $end): bool
    {
        $last = $this->tokens->from($end);
        $closing = $this->solid[$last] < 0 ? ',' : $this->tokens->text($this->solid[$last]);
        if ($this->fails[$first] < $last || $this->commas[$last] <= $this->commas[$first] || in_array($closing, [',', '.', '-'], true)) {
            return false;
        }
        return match ($this->within[$first]) {
            self::IN => $this->words[$last] === $this->words[$first],
            self::COLUMNS => true,
            default => false,
        };
    }

    private function forwards(): void
    {
        $inserting = false;
        $before = '';
        for ($i = 0; $i < $this->tokens->count; $i++) {
            $kind = $this->tokens->kinds[$i];
            $text = $kind === Tokens::WORD || $kind === Tokens::SIGN ? strtolower($this->tokens->text($i)) : '';
            $here = $this->within[$i];
            $this->within .= match (true) {
                $kind === Tokens::WORD => self::afterWord($text, $before, $inserting) ?? $here,
                $kind === Tokens::BLANK, $kind === Tokens::NUMBER, $kind === Tokens::QUOTED_NAME, $kind === Tokens::PARAMETER,
                $text === ',', $text === '.', $text === '-' => $here,
                $text === '(' && $before === 'in' => self::IN,
                default => self::NOTHING,
            };
            $inserting = $inserting || $text === 'into' || $text === 'insert' || $text === 'replace';
            $this->commas[] = $this->commas[$i] + ($text === ',' ? 1 : 0);
            $this->words[] = $this->words[$i] + ($kind === Tokens::WORD ? 1 : 0);
            $this->solid[] = $kind === Tokens::BLANK ? $this->solid[$i] : $i;
            $before = $kind === Tokens::BLANK ? $before : $text;
        }
    }

    /** Where reading fails when a value has to come next ($fails), and when one has just been read ($read). */
    private function backwards(): void
    {
        $n = $this->tokens->count;
        $this->fails = array_fill(0, $n + 1, $n);
        $read = $n;
        for ($i = $n - 1; $i >= 0; $i--) {
            $kind = $this->tokens->kinds[$i];
            $next = $this->fails[$i + 1];
            if ($kind === Tokens::BLANK) {
                $this->fails[$i] = $next;
                continue;
            }
            $text = $kind === Tokens::WORD || $kind === Tokens::SIGN ? strtolower($this->tokens->text($i)) : '';
            $joined = $i > 0 && $this->tokens->kinds[$i - 1] === Tokens::WORD;
            $this->fails[$i] = match (true) {
                $kind === Tokens::NUMBER, $kind === Tokens::WORD && !isset(Sql::KEYWORDS[$text]) => $read,
                $text === '-' => $next,
                default => $i,
            };
            $read = match (true) {
                $text === 'asc', $text === 'desc' => $read,
                $text === ',', $text === '.' && $joined => $next,
                default => $i,
            };
        }
    }

    /** The list that follows a word; null when the word is a part of the list it stands in. */
    private static function afterWord(string $word, string $before, bool $inserting): ?string
    {
        return match (true) {
            $word === 'by' => $before === 'order' || $before === 'group' ? self::COLUMNS : self::NOTHING,
            // INSERT INTO t (a, b) SELECT ...: another value there fills another column
            $word === 'select', $word === 'distinct' => $inserting ? self::NOTHING : self::COLUMNS,
            isset(self::NO_LIST[$word]) => self::NOTHING,
            default => null,
        };
    }
}
