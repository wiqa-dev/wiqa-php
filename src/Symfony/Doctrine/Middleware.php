<?php

declare(strict_types=1);

namespace Wiqa\Symfony\Doctrine;

use Doctrine\DBAL\Driver;
use Doctrine\DBAL\Driver\AbstractMySQLDriver;
use Doctrine\DBAL\Driver\AbstractPostgreSQLDriver;
use Doctrine\DBAL\Driver\AbstractSQLiteDriver;
use Doctrine\DBAL\Driver\AbstractSQLServerDriver;
use Doctrine\DBAL\Driver\Connection as DriverConnection;
use Doctrine\DBAL\Driver\Middleware as DriverMiddleware;
use Doctrine\DBAL\Driver\Middleware\AbstractDriverMiddleware;

/**
 * Wiqa in front of a Doctrine connection. The Symfony bundle adds it by itself. Without the bundle:
 * $config->setMiddlewares([new \Wiqa\Symfony\Doctrine\Middleware()])
 */
final class Middleware implements DriverMiddleware
{
    /** The servers by the names Doctrine has for its drivers. */
    private const SERVERS = [
        'pdo_mysql' => 'mysql', 'mysqli' => 'mysql', 'pdo_pgsql' => 'pgsql', 'pgsql' => 'pgsql', 'pdo_sqlite' => 'sqlite', 'sqlite3' => 'sqlite',
        'pdo_sqlsrv' => 'sqlsrv', 'sqlsrv' => 'sqlsrv', 'pdo_oci' => 'oci', 'oci8' => 'oci',
    ];

    public function wrap(Driver $driver): Driver
    {
        return new class ($driver) extends AbstractDriverMiddleware {
            private readonly string $kind;

            public function __construct(Driver $driver)
            {
                parent::__construct($driver);
                $this->kind = Middleware::kind($driver);
            }

            /** @param array<string, mixed> $params */
            public function connect(#[\SensitiveParameter] array $params): DriverConnection
            {
                return new Connection(parent::connect($params), Middleware::server($params['driver'] ?? '') ?? $this->kind);
            }
        };
    }

    /** @internal */
    public static function server(string $driver): ?string
    {
        return self::SERVERS[$driver] ?? null;
    }

    /** @internal for a driver of the app's own */
    public static function kind(Driver $driver): string
    {
        return match (true) {
            $driver instanceof AbstractMySQLDriver => 'mysql',
            $driver instanceof AbstractPostgreSQLDriver => 'pgsql',
            $driver instanceof AbstractSQLiteDriver => 'sqlite',
            $driver instanceof AbstractSQLServerDriver => 'sqlsrv',
            default => '',
        };
    }
}
