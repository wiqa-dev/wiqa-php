<?php

declare(strict_types=1);

namespace Wiqa\Pdo;

/**
 * PDO with Wiqa in front of the server: write new \Wiqa\Pdo\Pdo(...) where the app has new \PDO(...). It takes the same
 * arguments and is a \PDO wherever one is asked for.
 */
class Pdo extends \PDO
{
    use Guarded;

    /**
     * The class PHP 8.4 has for this server, with its own functions (\Pdo\Mysql, \Pdo\Pgsql, \Pdo\Sqlite), or this one.
     *
     * @param array<int, mixed>|null $options
     */
    public static function open(string $dsn, ?string $username = null, #[\SensitiveParameter] ?string $password = null, ?array $options = null): \PDO
    {
        $class = PHP_VERSION_ID < 80400 ? self::class : match (strtolower(explode(':', $dsn, 2)[0])) {
            'mysql' => class_exists(\Pdo\Mysql::class) ? Mysql::class : self::class,
            'pgsql' => class_exists(\Pdo\Pgsql::class) ? Pgsql::class : self::class,
            'sqlite' => class_exists(\Pdo\Sqlite::class) ? Sqlite::class : self::class,
            default => self::class,
        };
        return new $class($dsn, $username, $password, $options);
    }
}
