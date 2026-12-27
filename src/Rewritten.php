<?php

declare(strict_types=1);

namespace Wiqa;

/**
 * What an app makes of the spaces and the lines of a text before it puts it into a statement or a command. Such a form is
 * only a guess at what the app did, and the app's own statements hold words that people write too: it is looked for only
 * when it could be an attack by itself. The rules are those of forms.rs in the engine.
 */
final class Rewritten
{
    /** Bytes in the longest text that an app makes a file name, an address or a search out of. */
    private const LONGEST_NAME = 512;
    /** The same for a text that is spelled in other ways. */
    private const LONGEST_SPELLED = 4096;
    /** Where apps cut a text: the sizes of columns, titles and messages, in letters. */
    private const CUTS = [10, 15, 16, 20, 25, 30, 32, 40, 50, 60, 64, 70, 80, 100, 120, 128, 140, 150, 160, 180, 191, 200, 250, 255, 256, 300, 500, 512, 1000, 1024];
    private const MOST_CUT = 4096;
    private const W = '[\w\x80-\xFF]';
    /** Between the app's own quotes these join a text to the statement. */
    private const OPERATORS = 'or|and|xor|not|is|in|i?like|rlike|regexp|glob|match|between|div|mod|collate';
    private const CLAUSES = 'union|select|insert|update|delete|drop|exec|execute|having|order|group|limit|into|from|where';
    /** Functions no app writes with a name people use: they wait, read files or tell about the server. */
    private const FUNCTIONS = 'sleep|pg_sleep|benchmark|extractvalue|updatexml|load_file|load_extension|randomblob|pg_read_file|xp_cmdshell'
        . '|version|database|user|current_setting|char|chr|ascii|substr|substring';

    /** @return iterable<string> the text with its tags and its blanks changed, none empty */
    public static function spaced(string $text): iterable
    {
        if (str_contains($text, '<') && ($bare = trim((string) preg_replace('/<[^>]*+>/', ' ', $text))) !== '' && $bare !== $text && self::acts($bare)) {
            yield $bare;
        }
        $words = preg_split('/\s+/u', $text, -1, PREG_SPLIT_NO_EMPTY);
        $words = $words === false ? preg_split('/[ \t\r\n\v\f]+/', $text, -1, PREG_SPLIT_NO_EMPTY) : $words;
        if (count($words) < 2 || !self::acts($line = implode(' ', $words))) {
            return;
        }
        if ($line !== $text) {
            yield $line;
        }
        yield implode('', $words);
        if (strlen($line) <= self::LONGEST_NAME) {
            foreach (['_', '-', '+', '%'] as $between) {
                yield implode($between, $words);
            }
        }
    }

    /**
     * What stays of an attack when the app changes the name before it, cuts the text, or stores it in another spelling.
     *
     * @param bool $every in every spelling, or only in the one with all changes
     * @return iterable<string> none empty
     */
    public static function kept(string $text, bool $every): iterable
    {
        $tails = [ltrim($text, '0@+$')];
        if ($tails[0] === $text || preg_match('/^\w/', $tails[0]) !== 1) {
            $tails = [];
        }
        $part = self::fromTheQuote($text);
        // "a 'b'": a whole string of its own does nothing
        if ($part !== '' && strpos($part, $part[0], 1) !== strlen($part) - 1) {
            $tails[] = $part;
        }
        $part = $part === '' ? $tails[0] ?? $text : $part;
        if (preg_match('~^.*?(?:--|#|/\*)~s', $part, $until) === 1) {
            $tails[] = $until[0];
        }
        $quoted = strpbrk($text, '\'"`') !== false;
        $letters = preg_match_all('/./us', substr($text, 0, self::MOST_CUT), $all) > 0 ? $all[0] : [];
        if ($quoted && strlen($text) <= self::LONGEST_SPELLED && $letters !== []) {
            $tails[] = implode('', array_reverse($letters));
        }
        foreach (self::CUTS as $most) {
            if (count($letters) <= $most) {
                break;
            }
            $cut = implode('', array_slice($letters, 0, $most));
            $tails[] = self::fromTheQuote($cut);
            // "a > file", but not "price < 100 and"
            if (preg_match('/[;|&`$]|[<>]\s*+[^\s\d=<>]/', $cut) === 1 && self::runs($cut)) {
                $tails[] = $cut; // without a quote it is a piece of a statement that people may write too: "(a = 1 or"
            }
        }
        foreach ([...$tails, ...self::spellings($text, $every)] as $form) {
            $form = trim($form);
            if ($form !== '' && $form !== $text && self::acts($form)) {
                yield $form;
            }
        }
    }

    /** Is it one of the texts that kept() spells in other ways? */
    public static function isSpelled(string $text): bool
    {
        return preg_match('/[\x80-\xFF]/', $text) === 1 && strlen($text) <= self::LONGEST_SPELLED && self::acts(strtr($text, Spelling::ascii()));
    }

    private static function fromTheQuote(string $text): string
    {
        return (string) strpbrk($text, '\'"`');
    }

    /** @return list<string> */
    private static function spellings(string $text, bool $every): array
    {
        if (!self::isSpelled($text)) {
            return [];
        }
        $all = [$text];
        foreach (Spelling::changes() as $change) {
            foreach ($all as $spelling) {
                $changed = strtr($spelling, $change);
                if (!in_array($changed, $all, true)) {
                    $all[] = $changed;
                }
            }
        }
        $all = $every ? array_slice($all, 1) : [end($all)];
        return [...$all, ...array_map(self::fromTheQuote(...), $all)];
    }

    private static function acts(string $text): bool
    {
        return self::injects($text) || self::runs($text);
    }

    /** Could this text be an SQL injection by itself? */
    public static function injects(string $text): bool
    {
        $has = static fn (string $pattern): bool => preg_match("/$pattern/i", $text) !== 0; // a failure is no "no"
        $word = static fn (string $words): bool => $has('(?<!' . self::W . ")(?:$words)(?!" . self::W . ')');
        if (strpbrk($text, '\'"`') !== false) {
            return !self::isQuotedName($text);
        }
        if (str_contains($text, '/*') || str_contains($text, '$$')) {
            return true;
        }
        // something before them that ends, or something after them that starts
        if (str_contains($text, '--') || str_contains($text, '#') || str_contains($text, '||')) {
            return $has(self::W) && $text[0] !== '-' && $text[0] !== '#';
        }
        if ($has(';[^;]*' . self::W)) {
            return true;
        }
        $compares = strpbrk($text, '=<>') !== false;
        if (!$compares && !str_contains($text, '(') && !$has('(?<!' . self::W . ')(?!(?:between|and|\d+)(?!' . self::W . '))' . self::W)) {
            return false; // between 5 and 6
        }
        if ($has('^\d+(?!' . self::W . ')') && $word(self::OPERATORS)) {
            return true;
        }
        return (($compares || strpbrk($text, '0123456789') !== false) && $word('or|and|xor|having'))
            || ($word('select') && ($word('union') || str_contains($text, '(')))
            || ($word('waitfor') && $word('delay'))
            || ($word('case') && $word('when') && $word('then'))
            || $has('(?<!' . self::W . ')(?:' . self::FUNCTIONS . ')\s*+\(');
    }

    /** Could it make a shell do something by itself? "2>&1" and "$home" stand in commands of the app's own. */
    public static function runs(string $text): bool
    {
        if (str_contains($text, '$(') || str_contains($text, '`')) {
            return true;
        }
        return strpbrk(trim($text, ";|&<> \t\r\n"), ';|&<>') !== false && preg_match('/[a-z\x80-\xFF]/i', $text) !== 0;
    }

    /** A name in quotes ('new'), a part of one ('new), a possessive (the dogs'), a contraction (it's): they do nothing by themselves. */
    private static function isQuotedName(string $text): bool
    {
        $text = trim($text, ',.?!:');
        $text = str_starts_with($text, '(') ? substr($text, 1) : $text;
        $text = str_ends_with($text, ')') ? substr($text, 0, -1) : $text;
        if (preg_match('/^[\w\x80-\xFF\'"` .:@]*+$/D', $text) !== 1) {
            return false;
        }
        $whole = preg_match('/^[\'"`][^\'"`]++[\'"`]$/D', $text) === 1;
        $words = self::OPERATORS . ($whole ? '' : '|' . self::CLAUSES);
        return preg_match('/(?<!' . self::W . ")(?:$words)(?!" . self::W . ')/i', $text) === 0;
    }
}
