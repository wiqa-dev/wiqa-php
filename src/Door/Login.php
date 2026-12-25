<?php

declare(strict_types=1);

namespace Wiqa\Door;

use Wiqa\Facts;
use Wiqa\Inputs;

/** Is this request a try to log in, and with which account? */
final class Login
{
    /** A form error is a failed login too: Laravel answers 422 to a wrong password. */
    public const FAILED = [400, 401, 403, 422];
    private const ACCOUNT = '/^(e?-?mail|user(_?name)?|login|phone|mobile|account|identifier|national_?id)$/iD';
    private const LONGEST_ACCOUNT = 200;
    private const MOST_VARIABLES = 8;

    /** The account in lower case, '' when a password came without one, null when this is no login. */
    public static function account(Facts $facts): ?string
    {
        $body = $facts->parsed();
        $fields = is_array($body) ? iterator_to_array(self::fields($body, 2, 0), false) : [];
        [$account, $tried] = ['', false];
        foreach ($fields as [$name, $value]) {
            $tried = $tried || ($value !== null && $value !== '' && preg_match(Inputs::SECRET_NAME, $name) === 1);
            if ($account === '' && (is_string($value) || is_int($value)) && preg_match(self::ACCOUNT, $name) === 1) {
                $account = substr(strtolower(trim((string) $value)), 0, self::LONGEST_ACCOUNT);
            }
        }
        return $tried ? $account : null;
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
