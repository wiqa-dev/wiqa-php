<?php

declare(strict_types=1);

namespace Wiqa\Door;

use Wiqa\Facts;
use Wiqa\Inputs;

/** Is this request a try to log in, and with which accounts? */
final class Login
{
    /** A form error is a failed login too: Laravel answers 422 to a wrong password. */
    public const FAILED = [400, 401, 403, 422];
    private const ACCOUNT = '/^(e?-?mail|user(_?name)?|login|phone|mobile|account|identifier|national_?id)$/iD';
    private const LONGEST_ACCOUNT = 200;
    /** From so many different ones on a request names no account but tries to hide one. */
    private const MOST_ACCOUNTS = 8;
    private const HIDDEN = '*';
    private const MOST_VARIABLES = 8;

    /**
     * Every account the request names, in lower case: nobody knows which of the fields the app reads.
     *
     * @return list<string>|null none when a password came without one, null when this is no login
     */
    public static function accounts(Facts $facts): ?array
    {
        [$accounts, $tried] = [[], false];
        foreach ($facts->bodies() as $body) {
            foreach (is_array($body) ? self::fields($body, 2, 0) : [] as [$name, $value]) {
                $tried = $tried || ($value !== null && $value !== '' && preg_match(Inputs::SECRET_NAME, $name) === 1);
                if ((is_string($value) || is_int($value)) && trim((string) $value) !== '' && preg_match(self::ACCOUNT, $name) === 1) {
                    $accounts[] = substr(strtolower(trim((string) $value)), 0, self::LONGEST_ACCOUNT);
                }
            }
        }
        $accounts = array_values(array_unique($accounts));
        return $tried ? (count($accounts) > self::MOST_ACCOUNTS ? [self::HIDDEN] : $accounts) : null;
    }

    /**
     * Login forms are often one level down, {user: {email, password}}, or in the variables of a GraphQL query.
     *
     * @param array<mixed> $node
     * @return iterable<array{string, mixed}>
     */
    private static function fields(array $node, int $levels, int $depth): iterable
    {
        foreach ($node as $name => $value) {
            yield [(string) $name, $value];
            if ($levels > 0 && is_array($value)) {
                yield from self::fields($value, $name === 'variables' && $depth < self::MOST_VARIABLES ? $levels : $levels - 1, $depth + 1);
            }
        }
    }
}
