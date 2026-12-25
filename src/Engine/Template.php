<?php

declare(strict_types=1);

namespace Wiqa\Engine;

use Wiqa\Finding;

/**
 * Template injection: user text that becomes part of a template's code. Rendering "Hello {{ $name }}" with the user's name as
 * a value is safe whatever the name is. Building the template from it is not: Blade::render("Hello $name") runs the tags the
 * user typed on the server.
 *
 * The user's text is code when it opens a tag of its own, or stands inside one of the template's tags and holds more than a
 * word. A tag that only names a value ({{ name }}, {{ $user->name }}) is what people write in a mail template editor, and is let
 * through unless it names one of the engine's own objects. "jinja" is as in src/template.rs of the Rust engine, and what Twig
 * reads too; Blade is known only here.
 */
final class Template
{
    /** What opens and what closes. A tag that only prints a value comes first. */
    private const TAGS = [
        'jinja' => ['{{' => '}}', '{%' => '%}'],
        'blade' => ['{{' => '}}', '{!!' => '!!}', '<?' => '?>'],
    ];
    /** Tags that always do something. */
    private const STATEMENTS = ['{%', '<?'];
    /** Names that reach the engine rather than a value the app passed. "_" starts the others: _self, _context, __env. */
    private const INNER = ['config', 'self', 'request', 'settings', 'session', 'g', 'cycler', 'joiner', 'namespace', 'lipsum',
        'get_flashed_messages', 'url_for', 'process', 'global', 'globalthis', 'require', 'locals'];
    private const INNER_BLADE = ['app', 'this', 'globals', 'errors'];
    /** @php, @include('...'), and tags of components, whose names and attributes are code. */
    private const BLADE_CODE = '~(?<!\w)@(?:php|unset|eval|verbatim|endverbatim|endphp|(?:include|extends|component|livewire|use|inject|section|yield|push|prepend'
        . '|each|if|elseif|unless|isset|empty|switch|case|for|foreach|forelse|while|can|cannot|canany|json|js|lang|dd|dump|class|style|vite|method|props|aware'
        . '|env|session|error|once|fragment|slot|stack|break|continue|auth|guest|hasSection|choice|bool|checked|selected|disabled|readonly|required|context)\w*\s*\()'
        . '|</?x[-:]~i';
    private const MARKS = '{}%<>$#!@';
    private const EXPRESSION = "()[]{}|\"'`=+*;:,";
    private const SHORTEST_EXPRESSION = 4;
    private const MOST_WORK = 4_000_000_000;

    /**
     * @param list<string> $users
     * @param string $syntax blade or jinja
     */
    public static function check(string $source, array $users, string $syntax): ?Finding
    {
        $length = strlen($source);
        $spans = null;
        $work = 0;
        foreach ($users as $user) {
            if (strlen($user) < 2 || strlen($user) > $length) {
                continue;
            }
            if (($work += $length) > self::MOST_WORK) {
                return new Finding('template-injection', $syntax, 'user-code');
            }
            $at = strpos($source, $user);
            if ($at === false) {
                continue;
            }
            $marks = strpbrk($user, self::MARKS) !== false;
            $expression = strlen($user) >= self::SHORTEST_EXPRESSION && (str_contains($user, '__') || strpbrk($user, self::EXPRESSION) !== false);
            if ($marks && self::opensCode($user, $syntax)) {
                return new Finding('template-injection', $syntax, 'user-code');
            }
            if (!$marks && !$expression) {
                continue;
            }
            $spans ??= self::spans($source, $syntax);
            for (; $at !== false; $at = strpos($source, $user, $at + 1)) {
                $end = $at + strlen($user);
                if (($expression && self::within($spans, $at, $end)) || ($marks && self::completes($spans, $at, $end))) {
                    return new Finding('template-injection', $syntax, 'user-code');
                }
                if (++$work > self::MOST_WORK) {
                    break;
                }
            }
        }
        return null;
    }

    /** Does this text open a tag that does something? */
    private static function opensCode(string $user, string $syntax): bool
    {
        if ($syntax === 'blade' && preg_match(self::BLADE_CODE, $user) !== 0) {
            return true;
        }
        foreach (self::TAGS[$syntax] as $open => $close) {
            for ($at = strpos($user, $open); $at !== false; $at = strpos($user, $open, $end + strlen($close))) {
                $start = $at + strlen($open);
                $end = strpos($user, $close, $start);
                if ($end === false || in_array($open, self::STATEMENTS, true) || !self::namesValue(substr($user, $start, $end - $start), $syntax)) {
                    return true;
                }
            }
        }
        return false;
    }

    /** name, user.name, items.0.title, or $user->name in Blade: a value the app passed. */
    private static function namesValue(string $inside, string $syntax): bool
    {
        $inside = trim(Text::plainBlanks(rtrim(ltrim($inside, '=-'), '-')));
        if ($syntax === 'blade') {
            if ($inside === '' || $inside[0] !== '$') {
                return false; // a word alone is a constant, and anything else a call
            }
            $inside = str_replace(['?->', '->'], '.', substr($inside, 1));
        }
        foreach (explode('.', $inside) as $n => $part) {
            if ($part === '' || $part[0] === '_' || Text::wordEnd($part, 0) !== strlen($part) || $part === 'constructor' || $part === 'prototype') {
                return false;
            }
            if ($n === 0 && (Text::numberEnd($part, 0) > 0 || in_array(strtolower($part), self::INNER, true)
                || ($syntax === 'blade' && in_array(strtolower($part), self::INNER_BLADE, true)))) {
                return false;
            }
        }
        return true;
    }

    /**
     * Where the template's own tags are, in order.
     *
     * @return list<array{int, int, int, int, bool}> where the tag starts, what it holds starts and ends, it ends, and whether
     *     it does more than print a value
     */
    private static function spans(string $source, string $syntax): array
    {
        $spans = [];
        foreach (self::TAGS[$syntax] as $open => $close) {
            for ($at = strpos($source, $open); $at !== false; $at = strpos($source, $open, $to)) {
                $start = $at + strlen($open);
                $end = strpos($source, $close, $start);
                if ($end === false) {
                    break;
                }
                $to = $end + strlen($close);
                $code = in_array($open, self::STATEMENTS, true) || !self::namesValue(substr($source, $start, $end - $start), $syntax);
                $spans[] = [$at, $start, $end, $to, $code];
            }
        }
        usort($spans, static fn (array $a, array $b): int => $a[0] <=> $b[0]);
        return $spans;
    }

    /** @param list<array{int, int, int, int, bool}> $spans */
    private static function within(array $spans, int $at, int $end): bool
    {
        $span = $spans[self::countWhile($spans, static fn (array $s): bool => $s[2] < $end)] ?? null;
        return $span !== null && $span[1] <= $at;
    }

    /**
     * The user wrote part of a tag's marks, the rest came from another field ("{{" and "7*7}}").
     *
     * @param list<array{int, int, int, int, bool}> $spans
     */
    private static function completes(array $spans, int $at, int $end): bool
    {
        $first = self::countWhile($spans, static fn (array $s): bool => $s[3] <= $at);
        $last = self::countWhile($spans, static fn (array $s): bool => $s[0] < $end) - 1;
        foreach ([$first, $last] as $n) {
            [$from, $start, $stop, $to, $code] = $spans[$n] ?? [0, 0, 0, 0, false];
            if ($code && (($at < $start && $end > $from) || ($end > $stop && $at < $to))) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param list<array{int, int, int, int, bool}> $spans
     * @param callable(array{int, int, int, int, bool}): bool $holds for the first ones and not for the rest
     */
    private static function countWhile(array $spans, callable $holds): int
    {
        $low = 0;
        $high = count($spans);
        while ($low < $high) {
            $middle = ($low + $high) >> 1;
            if ($holds($spans[$middle])) {
                $low = $middle + 1;
            } else {
                $high = $middle;
            }
        }
        return $low;
    }
}
