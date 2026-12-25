<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Engine\Written;
use Wiqa\Finding;
use Wiqa\Visit;

/**
 * Mass assignment: the app saves the request as it came, so a visitor adds a field the form never had, role=admin, and it is
 * stored. A finding needs a field that decides what a user may do, written with the very value the request sent for it. A field
 * the app sets itself never fires, nor does an admin.
 */
final class MassGuard
{
    private const PRIVILEGED = [
        'role', 'roles', 'admin', 'isadmin', 'superuser', 'issuperuser', 'staff', 'isstaff', 'moderator', 'ismoderator', 'permission',
        'permissions', 'privileges', 'accesslevel', 'verified', 'isverified', 'emailverified', 'phoneverified', 'approved', 'isapproved',
        'balance', 'credit', 'credits', 'wallet', 'plan', 'tier', 'accounttype', 'usertype', 'subscription',
        'emailverifiedat', 'phoneverifiedat', // as Laravel names them
    ];
    private const MOST_DEPTH = 3;
    private const TRUE = ['1', 't', 'true'];
    private const FALSE = ['0', 'f', 'false'];

    /** @param array<int|string, mixed> $values bound to the statement: by place from 0, or by name */
    public static function check(string $sql, string $dialect, array $values): void
    {
        if (preg_match('/^\s*+(?:insert|replace|update)\b/i', $sql) !== 1) {
            return;
        }
        Visit::judge('fields', static function (Visit $visit) use ($sql, $dialect, $values): void {
            $rule = $visit->wiqa->options->massAssignment;
            $sent = $rule === 'off' || $visit->owner->admin ? [] : self::sent($visit);
            if ($sent === []) {
                return;
            }
            foreach (Written::by($sql, $dialect, $values) as [$column, $value]) {
                $name = self::plain($column);
                foreach ($sent[$name] ?? [] as $typed) {
                    if (self::same($typed, $value)) {
                        $finding = new Finding('mass-assignment', 'sql', $name);
                        $rule === 'block' ? $visit->handle($finding) : $visit->note($finding);
                        return;
                    }
                }
            }
        });
    }

    /** @return array<string, list<mixed>> */
    private static function sent(Visit $visit): array
    {
        return $visit->derived('privileged', static function () use ($visit): array {
            $found = [];
            foreach ($visit->sent() as $facts) {
                foreach ([...$facts->bodies(), $facts->query] as $fields) {
                    self::collect($fields, 0, $found);
                }
            }
            return $found;
        });
    }

    /** @param array<string, list<mixed>> $found */
    private static function collect(mixed $node, int $depth, array &$found): void
    {
        if (!is_array($node) || $depth > self::MOST_DEPTH) {
            return;
        }
        foreach ($node as $name => $value) {
            if (is_string($name) && $value !== null && $value !== '' && in_array($plain = self::plain($name), self::PRIVILEGED, true)
                && !in_array($value, $found[$plain] ?? [], true)) {
                $found[$plain][] = $value;
            }
            self::collect($value, $depth + 1, $found);
        }
    }

    /** is_admin, isAdmin and "Is-Admin" are one name. */
    private static function plain(string $name): string
    {
        return str_replace(['_', '-', ' '], '', strtolower($name));
    }

    private static function same(mixed $typed, mixed $written): bool
    {
        if (is_array($typed)) {
            return is_string($written) && json_decode($written, true) == $typed;
        }
        $written = $written instanceof \DateTimeInterface ? $written->format('Y-m-d H:i:s') : $written;
        if (!is_scalar($typed) || (!is_scalar($written) && !$written instanceof \Stringable)) {
            return false;
        }
        return in_array(self::text($written), self::readings($typed), true) || (is_bool($written) && in_array(self::text($typed), self::readings($written), true));
    }

    /** @return list<string> */
    private static function readings(bool|int|float|string $value): array
    {
        return match (true) {
            $value === true, $value === 'on', $value === 'yes' => [...self::TRUE, (string) $value],
            $value === false => self::FALSE,
            default => [self::text($value)],
        };
    }

    private static function text(mixed $value): string
    {
        return is_bool($value) ? ($value ? 'true' : 'false') : strtolower(trim((string) $value));
    }
}
