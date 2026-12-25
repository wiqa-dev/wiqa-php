<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/**
 * Value checks on what the user sent: a pattern that can stall a search, and markup that runs script. The same rules as
 * src/detect.rs of the Rust engine.
 */
final class Detect
{
    /** Only a text with one of these can be either. */
    public const SIGNS = '(:<&%';
    private const BLANKS = Text::BLANKS;
    /** The only letters beyond ASCII whose lower case is in it. */
    private const FOLDED = ["\u{212A}" => 'k', "\u{130}" => "i\u{307}"];
    private const ACTIVE_TAGS = ['script', 'iframe', 'frame', 'frameset', 'object', 'embed', 'applet', 'base', 'meta'];
    private const LETTERS = 'abcdefghijklmnopqrstuvwxyz';
    private const SHORTEST_HANDLER = 3;

    /** (a+)+, (\w*)*, (.+){2,}, (a|aa)+, ((ab)*)+ : shapes that backtrack without end. */
    public static function regexRisk(string $text): bool
    {
        if (!str_contains($text, '(')) {
            return false;
        }
        $text = Text::plainBlanks($text);
        return self::riskyGroup($text) || self::quantifiedTwice($text);
    }

    private static function riskyGroup(string $text): bool
    {
        $n = strlen($text);
        for ($at = strcspn($text, '(\\'); $at < $n; $at += strcspn($text, '(\\', $at)) {
            if ($text[$at] === '\\') {
                $at += 2; // "\(" is a bracket in the text, not a group
                continue;
            }
            $inside = ++$at;
            [$quantified, $alternation] = [false, false];
            while (true) {
                $at += strcspn($text, '()\\+*}|', $at);
                $sign = $text[$at] ?? '(';
                if ($sign === '(' || $sign === ')') {
                    break;
                }
                $quantified = $quantified || str_contains('+*}', $sign);
                $alternation = $alternation || $sign === '|';
                $at += $sign === '\\' ? 2 : 1;
            }
            if (($text[$at] ?? '') === ')') {
                $after = self::skip($text, $at + 1);
                if (($quantified && self::quantifies($text, $after)) || ($alternation && str_contains('+*', $text[$after] ?? ' '))) {
                    return true;
                }
            }
            $at = $inside; // an escape right behind the group is read again, as one
        }
        return false;
    }

    private static function quantifiedTwice(string $text): bool
    {
        $n = strlen($text);
        for ($at = strcspn($text, '+*}'); $at < $n; $at += strcspn($text, '+*}', $at)) {
            $at++;
            $close = self::skip($text, $at);
            if (($text[$close] ?? '') === ')' && self::quantifies($text, self::skip($text, $close + 1))) {
                return true;
            }
        }
        return false;
    }

    /** Does + or * or {n,m} stand here? */
    private static function quantifies(string $text, int $at): bool
    {
        $sign = $text[$at] ?? '';
        if ($sign !== '{') {
            return $sign === '+' || $sign === '*';
        }
        $digits = strspn($text, Text::DIGITS, $at + 1);
        $at += 1 + $digits;
        if ($digits > 0 && ($text[$at] ?? '') === ',') {
            $at += 1 + strspn($text, Text::DIGITS, $at + 1);
        }
        return $digits > 0 && ($text[$at] ?? '') === '}';
    }

    /**
     * Markup that would run script if a page showed it: <script>, <img onerror=...>, javascript: links, data:text/html.
     * Plain "<", "<3", "a < b" and HTML that cannot run script pass.
     */
    public static function xssRisk(string $text): bool
    {
        if (strpbrk($text, '<:&%') === false) {
            return false;
        }
        if (strpbrk($text, '&%') !== false) {
            $text = Decode::html(rawurldecode($text));
        }
        $text = strtolower(strtr(Text::plainBlanks($text), self::FOLDED));
        return self::activeMarkup($text) || self::scriptLink($text) || self::dataPage($text);
    }

    private static function activeMarkup(string $text): bool
    {
        $clean = 0;
        for ($at = strpos($text, '<'); $at !== false; $at = strpos($text, '<', $at + 1)) {
            if (self::activeTag($text, $at + 1) || self::eventHandler($text, $at + 1, $clean)) {
                return true;
            }
        }
        return false;
    }

    private static function activeTag(string $text, int $at): bool
    {
        $at = self::skip($text, $at);
        if (($text[$at] ?? '') === '/') {
            $at = self::skip($text, $at + 1);
        }
        $length = strspn($text, self::LETTERS, $at, 9);
        return in_array(substr($text, $at, $length), self::ACTIVE_TAGS, true) && !self::isWord($text, $at + $length);
    }

    /** $clean: an earlier tag was read up to there without a handler, so one that ends at the same ">" is not read again. */
    private static function eventHandler(string $text, int $at, int &$clean): bool
    {
        $at = self::skip($text, $at);
        if (strspn($text, self::LETTERS, $at, 1) === 0 || $at + 1 < $clean) {
            return false;
        }
        $end = $at + strcspn($text, '>', $at);
        for ($at++; ($at += strcspn($text, self::BLANKS . '/"\'', $at)) < $end; $at++) {
            if (substr_compare($text, 'on', $at + 1, 2) !== 0) {
                continue;
            }
            $letters = strspn($text, self::LETTERS, $at + 3);
            if ($letters >= self::SHORTEST_HANDLER && ($text[self::skip($text, $at + 3 + $letters)] ?? '') === '=') {
                return true;
            }
        }
        $clean = $end;
        return false;
    }

    private static function scriptLink(string $text): bool
    {
        // Browsers drop tabs and line ends anywhere in a link, and control characters before it. Where a line ended is kept:
        // "JavaScript:" as the first line of a text is a heading.
        $lines = str_contains($text, "\xC2") ? preg_replace('/\xC2[\x80-\x9F]/', "\1", $text) : $text;
        $link = '';
        $ended = [];
        foreach (preg_split('/([\x00-\x1F\x7F]+)/', $lines ?? '', -1, PREG_SPLIT_DELIM_CAPTURE) ?: throw new TooMuch('links') as $i => $part) {
            if ($i % 2 === 0) {
                $link .= $part;
            } elseif ($part[0] === "\n" || $part[0] === "\r") {
                $ended[strlen($link)] = true;
            }
        }
        foreach (['javascript', 'vbscript'] as $scheme) {
            for ($at = strpos($link, $scheme); $at !== false; $at = strpos($link, $scheme, $at + 1)) {
                $before = $at;
                while ($before > 0 && $link[$before - 1] === ' ') {
                    $before--;
                }
                if ($before > 0 && !str_contains('=("\'`', $link[$before - 1])) {
                    continue;
                }
                $colon = self::skip($link, $at + strlen($scheme));
                $next = $link[$colon + 1] ?? ' ';
                if (($link[$colon] ?? '') === ':' && $next !== ' ' && !($before === 0 && isset($ended[$colon + 1]))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static function dataPage(string $text): bool
    {
        for ($at = strpos($text, 'data'); $at !== false; $at = strpos($text, 'data', $at + 1)) {
            if (Text::wordBefore($text, $at)) {
                continue;
            }
            $colon = self::skip($text, $at + 4);
            if (($text[$colon] ?? '') === ':' && substr($text, self::skip($text, $colon + 1), 9) === 'text/html') {
                return true;
            }
        }
        return false;
    }

    private static function skip(string $text, int $at): int
    {
        return $at + strspn($text, self::BLANKS, $at);
    }

    private static function isWord(string $text, int $at): bool
    {
        $next = $text[$at] ?? ' ';
        return $next < "\x80" ? strspn($next, Text::WORD) === 1 : Text::isWideWord(Text::wide($text, $at)[0]);
    }
}
