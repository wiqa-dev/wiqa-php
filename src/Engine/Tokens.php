<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/**
 * A statement split the way its own server reads it. What a server takes for the end of a string or a comment decides where
 * a user's text stands, so a rule of another server here is a way past the check. The same as tokenize() in the Rust engine.
 */
final class Tokens
{
    public const BLANK = ' ';
    public const COMMENT = 'c';
    public const STRING = 's';
    public const QUOTED_NAME = 'q';
    public const PARAMETER = 'p';
    public const NUMBER = 'n';
    public const WORD = 'w';
    public const SIGN = 'o';

    private const MOST = 1_000_000;

    public readonly int $count;

    /**
     * Tokens are back to back: each ends where the next starts, and the last entry of $starts is the end of the text.
     *
     * @param list<int> $starts
     * @param string $kinds one letter per token
     */
    private function __construct(public readonly string $sql, public readonly array $starts, public readonly string $kinds)
    {
        $this->count = strlen($kinds);
    }

    public static function read(string $sql, string $dialect): self
    {
        $mysql = $dialect === 'mysql' || $dialect === 'mariadb';
        $postgres = $dialect === 'postgresql' || $dialect === 'postgres' || $dialect === 'cockroachdb';
        $mssql = $dialect === 'mssql';
        // [it's] is a name. Where the last one can end: none is looked for after that
        $lastBracket = $mssql || $dialect === 'sqlite' ? (int) strrpos($sql, ']') : 0;
        $hashComments = $mysql || $dialect === ''; // elsewhere an operator: data #>> '{a}'
        $n = strlen($sql);
        $running = false; // inside /*! ... */
        $starts = [];
        $kinds = '';
        for ($i = 0, $count = 0; $i < $n; $count++) {
            if ($count === self::MOST) {
                throw new TooMuch('too many tokens');
            }
            $starts[] = $i;
            $c = $sql[$i];
            $next = $sql[$i + 1] ?? '';
            if ($c >= "\x80") {
                [$i, $kind] = self::wide($sql, $i);
            } elseif ($next === "'" && ($c === 'N' || $c === 'n' || $c === 'E' || $c === 'e')) {
                $i = self::quoted($sql, $i + 2, "'", $mysql || $c === 'E' || $c === 'e'); // PostgreSQL: E'it\'s'
                $kind = self::STRING;
            } elseif (($length = strspn($sql, Text::BLANKS, $i)) > 0) {
                $i = self::blankEnd($sql, $i + $length);
                $kind = self::BLANK;
            } elseif ($c >= '0' && $c <= '9') {
                $i = self::number($sql, $i);
                $kind = self::NUMBER;
            } elseif (strspn($c, Text::WORD) === 1) {
                $i = Text::wordEnd($sql, $i);
                $kind = self::WORD;
            } elseif ($c === "'") {
                $i = self::quoted($sql, $i + 1, "'", $mysql);
                $kind = self::STRING;
            } elseif ($c === '"') {
                $i = self::quoted($sql, $i + 1, '"', $mysql); // MySQL: a string like any other
                $kind = self::QUOTED_NAME;
            } elseif ($c === '`') {
                $i = min($n, $i + 2 + strcspn($sql, '`', $i + 1));
                $kind = self::QUOTED_NAME;
            } elseif (($c === '#' && $hashComments) || ($c === '-' && $next === '-' && (!$mysql || self::endsDashes($sql, $i + 2)))) {
                $i += strcspn($sql, "\n", $i);
                $kind = self::COMMENT;
            } elseif ($c === '/' && $next === '*') {
                if ($mysql && (($sql[$i + 2] ?? '') === '!' || substr($sql, $i + 2, 2) === 'M!')) {
                    $i += $sql[$i + 2] === '!' ? 3 : 4; // /*!50000 ... */ is run: only its marks say nothing
                    $i += strspn($sql, Text::DIGITS, $i);
                    $running = true;
                    $kind = self::SIGN;
                } else {
                    $i = self::commentEnd($sql, $i + 2, $postgres || $mssql);
                    $kind = self::COMMENT;
                }
            } elseif ($running && $c === '*' && $next === '/') {
                $i += 2;
                $running = false;
                $kind = self::SIGN;
            } elseif ($c === '$' && $postgres && ($end = self::dollarEnd($sql, $i)) > $i) {
                $i = $end;
                $kind = self::STRING;
            } elseif ($c === '[' && $i < $lastBracket) {
                $i = $mssql ? self::quoted($sql, $i + 1, ']', false) : (int) strpos($sql, ']', $i) + 1; // SQL Server: ]] stands for ]
                $kind = self::QUOTED_NAME;
            } elseif (($end = self::parameterEnd($sql, $i, $c)) > $i) {
                $i = $end;
                $kind = self::PARAMETER;
            } else {
                $i++;
                $kind = self::SIGN;
            }
            $kinds .= $kind;
        }
        $starts[] = $n;
        return new self($sql, $starts, $kinds);
    }

    public function text(int $index): string
    {
        return substr($this->sql, $this->starts[$index], $this->starts[$index + 1] - $this->starts[$index]);
    }

    /** The first token that ends after the byte $at. */
    public function reaching(int $at): int
    {
        return $this->from($at + 1) - 1;
    }

    /** How many tokens start before the byte $at, which is also the first that starts at it or after. */
    public function from(int $at): int
    {
        $low = 0;
        $high = $this->count;
        while ($low < $high) {
            $middle = ($low + $high) >> 1;
            if ($this->starts[$middle] < $at) {
                $low = $middle + 1;
            } else {
                $high = $middle;
            }
        }
        return $low;
    }

    /** @return array{int, string} the end and the kind of the token that starts with a character beyond ASCII */
    private static function wide(string $sql, int $i): array
    {
        [$code, $length] = Text::wide($sql, $i);
        if (Text::isWideBlank($code)) {
            return [self::blankEnd($sql, $i), self::BLANK];
        }
        if (Text::isWideNumber($code)) {
            return [self::number($sql, $i), self::NUMBER];
        }
        return Text::isWideWord($code) ? [Text::wordEnd($sql, $i), self::WORD] : [$i + $length, self::SIGN];
    }

    private static function blankEnd(string $sql, int $i): int
    {
        while (true) {
            $i += strspn($sql, Text::BLANKS, $i);
            if (!isset($sql[$i]) || $sql[$i] < "\x80") {
                return $i;
            }
            [$code, $length] = Text::wide($sql, $i);
            if (!Text::isWideBlank($code)) {
                return $i;
            }
            $i += $length;
        }
    }

    /** MySQL reads "--" as a comment only before a blank or a control character, or at the end. */
    private static function endsDashes(string $sql, int $i): bool
    {
        $c = $sql[$i] ?? '';
        if ($c === '' || $c <= ' ' || $c === "\x7F") {
            return true;
        }
        if ($c < "\x80") {
            return false;
        }
        $code = Text::wide($sql, $i)[0];
        return Text::isWideBlank($code) || ($code >= 0x80 && $code <= 0x9F);
    }

    /** On PostgreSQL and SQL Server a comment inside a comment ends for itself. */
    private static function commentEnd(string $sql, int $i, bool $nested): int
    {
        $end = strpos($sql, '*/', $i);
        $inner = $nested ? strpos($sql, '/*', $i) : false;
        for ($open = 1; $open > 0; $i = $at + 2) {
            if ($end === false && $inner === false) {
                return strlen($sql);
            }
            $opens = $inner !== false && ($end === false || $inner < $end);
            $open += $opens ? 1 : -1;
            $at = $opens ? $inner : $end;
            // only the one that was passed is looked for again, so that "/*/*/*..." is not slow
            $end = $end !== false && $end < $at + 2 ? strpos($sql, '*/', $at + 2) : $end;
            $inner = $inner !== false && $inner < $at + 2 ? strpos($sql, '/*', $at + 2) : $inner;
        }
        return $i;
    }

    /** PostgreSQL: $$it's$$ and $tag$ ... $tag$ are strings. Answers $i when none starts here. */
    private static function dollarEnd(string $sql, int $i): int
    {
        if (Text::wordBefore($sql, $i)) {
            return $i; // a$b$ is a name
        }
        $after = strspn($sql, Text::DIGITS, $i + 1, 1) === 1 ? $i + 1 : Text::wordEnd($sql, $i + 1);
        if (($sql[$after] ?? '') !== '$') {
            return $i;
        }
        $mark = substr($sql, $i, $after + 1 - $i);
        $end = strpos($sql, $mark, $after + 1);
        return $end === false ? strlen($sql) : $end + strlen($mark);
    }

    /** The end of a string whose opening quote ends at $i. A doubled quote is a part of it. */
    private static function quoted(string $sql, int $i, string $quote, bool $escapes): int
    {
        $n = strlen($sql);
        $signs = $escapes ? $quote . '\\' : $quote;
        while (true) {
            $i += strcspn($sql, $signs, $i);
            if ($i >= $n) {
                return $n;
            }
            if ($sql[$i] === $quote && ($sql[$i + 1] ?? '') !== $quote) {
                return $i + 1;
            }
            $i += 2;
        }
    }

    private static function number(string $sql, int $i): int
    {
        $i = Text::numberEnd($sql, $i);
        if (($sql[$i] ?? '') === '.') {
            $end = Text::numberEnd($sql, $i + 1);
            $i = $end > $i + 1 ? $end : $i;
        }
        $c = $sql[$i] ?? '';
        if ($c === 'e' || $c === 'E') {
            $sign = $sql[$i + 1] ?? '';
            $digits = $i + ($sign === '+' || $sign === '-' ? 2 : 1);
            $end = Text::numberEnd($sql, $digits);
            $i = $end > $digits ? $end : $i;
        }
        return $i;
    }

    /** ? | %s | %(name)s | :name | $1. Answers $i when there is none. */
    private static function parameterEnd(string $sql, int $i, string $c): int
    {
        if ($c === '?') {
            return $i + 1;
        }
        if ($c === ':') {
            $end = Text::wordEnd($sql, $i + 1);
            return $end > $i + 1 ? $end : $i;
        }
        if ($c === '$') {
            $digits = strspn($sql, Text::DIGITS, $i + 1);
            return $digits > 0 ? $i + 1 + $digits : $i;
        }
        if ($c === '%') {
            $next = $sql[$i + 1] ?? '';
            if ($next === 's') {
                return $i + 2;
            }
            if ($next === '(') {
                $end = Text::wordEnd($sql, $i + 2);
                return $end > $i + 2 && substr($sql, $end, 2) === ')s' ? $end + 2 : $i;
            }
        }
        return $i;
    }
}
