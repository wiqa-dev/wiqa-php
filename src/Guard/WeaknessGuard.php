<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Door\Login;
use Wiqa\Finding;
use Wiqa\Visit;

/** Weaknesses in the app's own code: a password kept as md5 or sha1, and tokens signed with a key people guess. Logged, never blocked. */
final class WeaknessGuard
{
    /** Not sha256: that is also a correct step before bcrypt. */
    private const FAST = ['md5', 'sha1'];
    /** Longer data than the password and a salt is no password. */
    private const LONGEST_SALT = 128;
    private const SHORTEST_KEY = 32;
    private const KNOWN_KEYS = ['secret', 'secret_key', 'secretkey', 'changeme', 'change-me', 'password', 'jwt_secret', 'jwt-secret', 'your-secret-key',
        'your_secret_key', 'mysecret', 'supersecret', 'super-secret', 'secret123', '123456', 'development', 'dev', 'test', 'key', 'default'];
    /** The first two parts of a token, which are what is signed. */
    private const TOKEN = '/^eyJ[\w-]+\.[\w-]+$/D';

    public static function hash(string $algorithm, string $data): void
    {
        $algorithm = strtolower($algorithm);
        if (!in_array($algorithm, self::FAST, true) || Visit::current() === null) {
            return;
        }
        Visit::judge('hash', static function (Visit $visit) use ($algorithm, $data): void {
            foreach ($visit->derived('passwords', static fn (): array => Login::passwords($visit->sent())) as $password) {
                if (strlen($data) <= strlen($password) + self::LONGEST_SALT && (str_starts_with($data, $password) || str_ends_with($data, $password))) {
                    $visit->notice(new Finding('weak-password-hash', 'hash', $algorithm));
                    return;
                }
            }
        });
    }

    /** hash_hmac() of the app's own that signs a token. */
    public static function signature(string $algorithm, string $data, string $key): void
    {
        if (preg_match(self::TOKEN, $data) === 1) {
            self::tokenKey($key, $algorithm, 'hash_hmac');
        }
    }

    /** @param string $where the call or the setting the key stands in. The key itself is never logged. */
    public static function tokenKey(string $key, string $algorithm, string $where): void
    {
        $weak = match (true) {
            preg_match('/^(?:hs|sha)\d/i', $algorithm) !== 1 => null, // a pair of keys, not one that both sides know
            in_array(strtolower(trim($key)), self::KNOWN_KEYS, true) => 'well-known-secret',
            strlen($key) < self::SHORTEST_KEY => 'short-secret',
            default => null,
        };
        if ($weak !== null) {
            Visit::judge('token', static fn (Visit $visit) => $visit->notice(new Finding('jwt-misuse', $where, $weak)));
        }
    }
}
