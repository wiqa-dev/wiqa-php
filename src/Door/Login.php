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
    /** Also what a form says about a mistake in any other field. */
    public const FORM_MISTAKE = [400, 422];
    /** What a second step asks for, by its name or by its look: whoever guesses it sends the same password each time. */
    private const CODE = '/code|token|otp|pin|answer|secret|2fa|mfa/i';
    private const ONCE = '/(?:otp|pin|passcode)$/iD';
    private const SHORTEST_PASSWORD = 4;
    private const SHORT_NUMBER = '/^\s*+\d{4,8}\s*+$/D';
    /** Numbers people correct in a form, which no app asks for as a secret. */
    private const PLAIN = '/(?:zip|(?:zip|post|postal|country|area|city)[ _-]?code|price|amount|quantity|qty|phone|mobile|tel|fax'
        . '|street|building|floor|apartment|house)(?:[ _-]?(?:number|no))?$/iD';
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
     * The passwords a request holds. Codes that are used once are none: a fast hash is enough for them.
     *
     * @param list<Facts> $sent
     * @return list<string>
     */
    public static function passwords(array $sent): array
    {
        $passwords = [];
        foreach ($sent as $facts) {
            foreach ($facts->bodies() as $body) {
                foreach (is_array($body) ? self::fields($body, 2, 0) : [] as [$name, $value]) {
                    if (is_string($value) && strlen($value) >= self::SHORTEST_PASSWORD && preg_match(Inputs::SECRET_NAME, $name) === 1 && preg_match(self::ONCE, $name) !== 1) {
                        $passwords[] = $value;
                    }
                }
            }
        }
        return array_values(array_unique($passwords));
    }

    /**
     * A mark of the secrets the request tries, or '' when it names no account. For the same account after a form mistake they
     * are no new guess. Two bytes of a hash: enough to tell guesses apart, too little to learn the password from.
     *
     * @param list<string> $accounts
     * @param string $key without it an attacker could choose guesses that share a mark
     */
    public static function mark(Facts $facts, array $accounts, string $key): string
    {
        if ($accounts === [] || $accounts === [self::HIDDEN] || $key === '') {
            return '';
        }
        $tried = [];
        foreach ($facts->bodies() as $body) {
            foreach (is_array($body) ? self::fields($body, 2, 0) : [] as [$name, $value]) {
                if (preg_match(Inputs::SECRET_NAME, $name) === 1 || (preg_match(self::PLAIN, $name) !== 1 && (preg_match(self::CODE, $name) === 1
                    || ((is_string($value) || is_int($value)) && preg_match(self::SHORT_NUMBER, (string) $value) === 1)))) {
                    $tried[] = [$name, $value];
                }
            }
        }
        return substr(hash_hmac('sha256', serialize($tried), $key), 0, 4);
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
