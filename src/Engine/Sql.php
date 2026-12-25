<?php

declare(strict_types=1);

namespace Wiqa\Engine;

use Wiqa\Finding;

/**
 * SQL injection, judged structurally: a user string is an injection only if it appears in the SQL the database will parse
 * AND changes its structure. A place is benign when it sits entirely inside one string, quoted name or comment, or is
 * exactly one number (-5 included, where a value is expected) or one word. Bound parameters never put user text in the
 * SQL, so they can never produce a finding.
 *
 * The same rules as src/sql.rs of the Rust engine; tools/compare.php holds the two side by side.
 */
final class Sql
{
    public const KIND = 'sql-injection';

    public const KEYWORDS = [
        'or' => 1, 'and' => 1, 'not' => 1, 'union' => 1, 'select' => 1, 'insert' => 1, 'update' => 1, 'delete' => 1, 'drop' => 1,
        'exec' => 1, 'execute' => 1, 'sleep' => 1, 'benchmark' => 1, 'waitfor' => 1, 'having' => 1, 'order' => 1, 'group' => 1,
        'limit' => 1, 'offset' => 1, 'like' => 1, 'null' => 1, 'into' => 1, 'from' => 1, 'where' => 1,
    ];
    private const SIGNS = '\'"`;()=<>|&+-*/#%,';
    /**
     * One sign alone ("*" or "=" typed in a search box) is in most statements anyway and is no attack by itself. The signs
     * that open or close something, or do so next to their like (quotes, ; # - / |), are still judged.
     */
    private const HARMLESS_ALONE = '*=,()<>+%&';
    private const CLASSES = [
        'union' => 'union', 'sleep' => 'time-based', 'benchmark' => 'time-based', 'waitfor' => 'time-based', ';' => 'stacked-query',
        '--' => 'comment', '/*' => 'comment', '#' => 'comment', "'" => 'quote-breakout', '"' => 'quote-breakout',
    ];
    /** Values times bytes of SQL up to which each value is looked for by itself, in the order it was sent. */
    private const ONE_BY_ONE = 2_000_000;

    /**
     * @param array<string>|Many $users what the user sent; Many when the same thousands are looked for in statement after statement
     * @param string $dialect "mysql", "mariadb", "postgresql", "sqlite"..., or "" when nobody knows
     * @param bool $anyCase the texts are in lower case and are found in any: strtoupper(), ucfirst() and their like hide nothing
     * @param iterable<string> $long more texts, taken one after the other
     */
    public static function check(string $sql, array|Many $users, string $dialect, bool $anyCase = false, iterable $long = []): ?Finding
    {
        $length = strlen($sql);
        $searched = $anyCase ? strtolower($sql) : $sql;
        $statement = new Statement($sql, $searched, $dialect);
        $asked = '';
        try {
            if (is_array($users) && count($users) * $length > self::ONE_BY_ONE) {
                $users = new Many(array_filter($users, static fn (string $user): bool => $user !== '' && self::meaningful($user)));
            }
            if ($users instanceof Many) {
                $asked = $users->any();
                $found = $users->first($searched, $statement);
                if ($found !== null) {
                    return self::finding($found, $dialect);
                }
                $users = [];
            }
            foreach ([$users, $long] as $some) {
                foreach ($some as $user) {
                    $asked = $user;
                    $place = $user === '' ? false : $statement->find($user, 0);
                    if ($place !== false && self::meaningful($user) && $statement->changedBy($user, $place)) {
                        return self::finding($user, $dialect);
                    }
                }
            }
        } catch (TooMuch) {
            return self::finding($asked, $dialect); // more than can be looked at: refused, not skipped
        }
        return null;
    }

    /** Text that could change a statement's structure: punctuation, or an SQL keyword as a whole word. */
    public static function meaningful(string $user): bool
    {
        if (strlen($user) === 1 && str_contains(self::HARMLESS_ALONE, $user)) {
            return false;
        }
        return strpbrk($user, self::SIGNS) !== false || str_contains($user, '$$') || self::hasKeyword($user);
    }

    /** An SQL keyword as a whole word. */
    public static function hasKeyword(string $user): bool
    {
        $n = strlen($user);
        for ($at = strcspn($user, Text::WORD); $at < $n; $at += strcspn($user, Text::WORD, $at)) {
            $length = strspn($user, Text::WORD, $at);
            // no keyword is longer than nine letters, and none stands inside a longer word of any script
            if ($length > 1 && $length < 10 && isset(self::KEYWORDS[strtolower(substr($user, $at, $length))])
                && !Text::wordBefore($user, $at) && Text::wordEnd($user, $at) === $at + $length) {
                return true;
            }
            $at += $length;
        }
        return false;
    }

    private static function finding(string $user, string $dialect): Finding
    {
        return new Finding(self::KIND, 'sql.' . ($dialect === '' ? 'db' : $dialect), self::describe($user));
    }

    private static function describe(string $user): string
    {
        $lowered = str_replace("\u{212A}", 'k', strtolower($user)); // the Kelvin sign is a k
        foreach (self::CLASSES as $marker => $class) {
            if (str_contains($lowered, $marker)) {
                return $class;
            }
        }
        return 'structure-change';
    }
}
