<?php

declare(strict_types=1);

namespace Wiqa\Engine;

use Wiqa\Finding;

/**
 * Command injection: user text that changes the shape of a command. Fires only when a value the user sent is in the command
 * and is not fully quoted: a sign the shell would act on, a quote that ends the quoting, or an option slipped in. The same
 * rules as src/shell.rs of the Rust engine.
 */
final class Shell
{
    private const KIND = 'command-injection';
    private const POSIX_META = ";|&`$()<>\n\r'\"";
    private const WINDOWS_META = "&|<>^\n\r%'\"";
    private const POSIX_OPERATORS = ";|&()<>\n\r";
    private const WINDOWS_OPERATORS = "&|<>\n\r";
    private const CLASSES = [
        ';' => 'command-chaining', '&&' => 'command-chaining', '||' => 'command-chaining', '|' => 'pipe', '`' => 'substitution',
        '$(' => 'substitution', '$' => 'variable', '>' => 'redirect', '<' => 'redirect', "\n" => 'newline', '&' => 'background',
        "'" => 'quote-breakout', '"' => 'quote-breakout',
    ];
    /** Values times bytes of the command that are looked at. More is refused, never let through unread. */
    private const MOST_WORK = 4_000_000_000;

    /**
     * A command line run through a shell: sh -c, or cmd.exe when $windows.
     *
     * @param list<string> $users
     */
    public static function check(string $command, array $users, bool $windows): ?Finding
    {
        $length = strlen($command);
        $meta = $windows ? self::WINDOWS_META : self::POSIX_META;
        $work = 0;
        $present = [];
        foreach ($users as $user) {
            if ($user === '' || strlen($user) > $length || (strpbrk($user, $meta) === false && self::options($user) === [])) {
                continue;
            }
            if (($work += $length) > self::MOST_WORK) {
                return new Finding(self::KIND, 'shell', 'structure-change');
            }
            if (str_contains($command, $user)) {
                $present[] = $user;
            }
        }
        if ($present === []) {
            return null;
        }
        $words = $windows ? self::windowsWords($command) : self::posixWords($command);
        $given = [];
        foreach ($words as [$text]) {
            if ($text === '--') {
                break; // after it nothing is an option any more
            }
            $given[$text] = true;
        }
        foreach ($present as $user) {
            if (($work += $length) > self::MOST_WORK) {
                return new Finding(self::KIND, 'shell', 'structure-change');
            }
            if (strpbrk($user, $meta) !== false && self::insideWords($words, $user, $windows) < substr_count($command, $user)) {
                return new Finding(self::KIND, 'shell', self::classOf($user));
            }
            foreach (self::options($user) as $option) {
                if (isset($given[$option])) {
                    return new Finding(self::KIND, 'shell', 'option-injection');
                }
            }
        }
        return null;
    }

    /**
     * No shell: arguments are data, except an option the user slipped in (git --upload-pack=..., -o file). The program itself
     * is not looked at.
     *
     * @param list<string> $argv
     * @param list<string> $users
     */
    public static function checkArguments(array $argv, array $users): ?Finding
    {
        $options = [];
        foreach (array_slice($argv, 1) as $argument) {
            if ($argument === '--') {
                break;
            }
            if (self::looksLikeOption($argument)) {
                $options[$argument] = true;
            }
        }
        foreach ($options === [] ? [] : $users as $user) {
            if (isset($options[$user])) {
                return new Finding(self::KIND, 'exec', 'option-injection');
            }
        }
        return null;
    }

    /** -o, --upload-pack=x. ASCII only: an Arabic aside like "-ببساطة-" or a bare "--" is no option. */
    private static function looksLikeOption(string $text): bool
    {
        return preg_match('/^--?[A-Za-z][A-Za-z0-9_.-]*(?:=|$)/D', $text) === 1;
    }

    /** @return list<string> */
    private static function options(string $user): array
    {
        if (!str_contains($user, '-')) {
            return [];
        }
        $words = explode(' ', strtr(Text::plainBlanks($user), "	
", '     '));
        return array_values(array_filter($words, self::looksLikeOption(...)));
    }

    /**
     * How often the command holds the value inside one word, with nothing in it the shell expands.
     *
     * @param list<array{string, list<int>}> $words
     */
    private static function insideWords(array $words, string $user, bool $windows): int
    {
        // on Windows a % is only text unless it opens a %NAME%
        $expands = !$windows || preg_match('/%[^%\s]+%/', Text::plainBlanks($user)) === 1;
        $count = 0;
        foreach ($words as [$text, $live]) {
            for ($at = strpos($text, $user); $at !== false; $at = strpos($text, $user, $at + 1)) {
                $end = $at + strlen($user);
                $count += $expands && self::anyBetween($live, $at, $end) ? 0 : 1;
            }
        }
        return $count;
    }

    /** @param list<int> $sorted */
    private static function anyBetween(array $sorted, int $from, int $to): bool
    {
        $low = 0;
        $high = count($sorted);
        while ($low < $high) {
            $middle = ($low + $high) >> 1;
            if ($sorted[$middle] < $from) {
                $low = $middle + 1;
            } else {
                $high = $middle;
            }
        }
        return isset($sorted[$low]) && $sorted[$low] < $to;
    }

    private static function classOf(string $user): string
    {
        foreach (self::CLASSES as $sign => $class) {
            if (str_contains($user, (string) $sign)) {
                return $class;
            }
        }
        return 'structure-change';
    }

    /**
     * The command cut the way sh cuts it: each word without its quotes, and where in it a $ or ` still expands. An operator
     * is an empty word.
     *
     * @return list<array{string, list<int>}>
     */
    private static function posixWords(string $command): array
    {
        [$words, $word, $live, $open, $quote] = [[], '', [], false, ''];
        $n = strlen($command);
        for ($i = 0; $i < $n;) {
            $c = $command[$i];
            if ($quote === "'") {
                $length = strcspn($command, "'", $i);
                $word .= substr($command, $i, $length);
                $i += $length + 1;
                $quote = $i > $n ? $quote : '';
            } elseif ($quote === '"') {
                if ($c === '"') {
                    $quote = '';
                } elseif ($c === '\\' && $i + 1 < $n && str_contains("$`\"\\\n", $command[$i + 1])) {
                    $word .= $command[++$i];
                } else {
                    if ($c === '$' || $c === '`') {
                        $live[] = strlen($word);
                    }
                    $word .= $c;
                }
                $i++;
            } elseif ($c === '\\' && $i + 1 < $n) {
                $next = $command[$i + 1] === "\n" ? '' : self::character($command, $i + 1);
                $word .= $next;
                $i += 1 + max(1, strlen($next));
                $open = true;
            } elseif ($c === "'" || $c === '"') {
                $quote = $c;
                $open = true;
                $i++;
            } elseif (($blank = self::blank($command, $i)) > 0 || str_contains(self::POSIX_OPERATORS, $c)) {
                if ($open) {
                    $words[] = [$word, $live];
                    [$word, $live, $open] = ['', [], false];
                }
                if ($blank === 0) {
                    $words[] = ['', []];
                }
                $i += max(1, $blank);
            } else {
                if ($c === '$' || $c === '`') {
                    $live[] = strlen($word);
                }
                $character = self::character($command, $i);
                $word .= $character;
                $i += strlen($character);
                $open = true;
            }
        }
        if ($open) {
            $words[] = [$word, $live];
        }
        return $words;
    }

    /** @return list<array{string, list<int>}> the same for cmd.exe, where % expands even between quotes */
    private static function windowsWords(string $command): array
    {
        [$words, $word, $live, $open, $quoted] = [[], '', [], false, false];
        $n = strlen($command);
        for ($i = 0; $i < $n;) {
            $c = $command[$i];
            if ($c === '"') {
                $quoted = !$quoted;
                $open = true;
                $i++;
            } elseif ($c === '%') {
                $live[] = strlen($word);
                $word .= $c;
                $open = true;
                $i++;
            } elseif ($quoted) {
                $word .= $c;
                $i++;
            } elseif ($c === '^' && $i + 1 < $n) {
                $next = self::character($command, $i + 1);
                $word .= $next;
                $open = true;
                $i += 1 + strlen($next);
            } elseif (($blank = self::blank($command, $i)) > 0 || str_contains(self::WINDOWS_OPERATORS, $c)) {
                if ($open) {
                    $words[] = [$word, $live];
                    [$word, $live, $open] = ['', [], false];
                }
                if ($blank === 0) {
                    $words[] = ['', []];
                }
                $i += max(1, $blank);
            } else {
                $character = self::character($command, $i);
                $word .= $character;
                $i += strlen($character);
                $open = true;
            }
        }
        if ($open) {
            $words[] = [$word, $live];
        }
        return $words;
    }

    private static function character(string $text, int $at): string
    {
        return $text[$at] < "\x80" ? $text[$at] : substr($text, $at, Text::wide($text, $at)[1]);
    }

    /** The length of the blank that stands here; an end of line is an operator. */
    private static function blank(string $text, int $at): int
    {
        if ($text[$at] < "\x80") {
            return str_contains("\t\v\f ", $text[$at]) ? 1 : 0;
        }
        [$code, $length] = Text::wide($text, $at);
        return Text::isWideBlank($code) ? $length : 0;
    }
}
