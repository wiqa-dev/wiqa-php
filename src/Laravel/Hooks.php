<?php

declare(strict_types=1);

namespace Wiqa\Laravel;

use Illuminate\Contracts\Foundation\Application;
use Illuminate\Database\Connection;
use Illuminate\Database\Connectors;
use Illuminate\Database\Events\ConnectionEstablished;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Http\Client\Factory as HttpFactory;
use Illuminate\Process\Factory as ProcessFactory;
use Wiqa\Guard\DatabaseGuard;
use Wiqa\Guard\HttpMiddleware;
use Wiqa\Guard\TemplateGuard;
use Wiqa\Pdo\Question;
use Wiqa\Visit;

/** Puts the guards at Laravel's own calls that reach outside the app. What the app bound to something of its own is left alone. */
final class Hooks
{
    /** @var \WeakMap<Connection, true>|null one for the process: a connection outlives the app object under Octane */
    private static ?\WeakMap $watched = null;

    /** Before anything is opened. */
    public static function register(Application $app): void
    {
        $connectors = [
            'mysql' => static fn () => new class () extends Connectors\MySqlConnector {
                use GuardedConnector;
            },
            'mariadb' => static fn () => new class () extends Connectors\MariaDbConnector {
                use GuardedConnector;
            },
            'pgsql' => static fn () => new class () extends Connectors\PostgresConnector {
                use GuardedConnector;
            },
            'sqlite' => static fn () => new class () extends Connectors\SQLiteConnector {
                use GuardedConnector;
            },
            'sqlsrv' => static fn () => new class () extends Connectors\SqlServerConnector {
                use GuardedConnector;
            },
        ];
        foreach ($connectors as $driver => $make) {
            $app->bindIf("db.connector.$driver", $make);
        }
        $app->singletonIf(ProcessFactory::class, GuardedProcesses::class);
        $app->extend('files', static fn (object $files): object => $files::class === Filesystem::class ? new GuardedFiles() : $files);
    }

    public static function watchDatabase(Application $app): void
    {
        // a connection made later, or made again after the server dropped it, says so
        $app['events']->listen(ConnectionEstablished::class, static fn (ConnectionEstablished $event) => self::watch($event->connection));
        $app->afterResolving('db', static fn (object $manager) => self::watchAll($manager));
        if ($app->resolved('db')) {
            self::watchAll($app['db']);
        }
    }

    public static function watchRest(Application $app): void
    {
        $app->afterResolving(HttpFactory::class, static fn (HttpFactory $http) => $http->globalMiddleware(new HttpMiddleware()));
        // Blade::render() writes the text it is given into a view of its own
        $watch = static fn (object $views) => $views->creator('__components::*', static function (object $view): void {
            if (Visit::current() !== null && is_file($view->getPath())) {
                TemplateGuard::check((string) @file_get_contents($view->getPath()), 'blade');
            }
        });
        $app->afterResolving('view', $watch);
        if ($app->resolved('view')) {
            $watch($app['view']);
        }
    }

    private static function watchAll(object $manager): void
    {
        foreach ($manager->getConnections() as $connection) {
            self::watch($connection);
        }
    }

    /** Also on a connection the app opens in its own way, where nobody sees what the PDO object is given. */
    private static function watch(Connection $connection): void
    {
        self::$watched ??= new \WeakMap();
        if (isset(self::$watched[$connection])) {
            return;
        }
        self::$watched[$connection] = true;
        $connection->beforeExecuting(static function (string $sql, array $bindings, Connection $on): void {
            $visit = Visit::current();
            if ($visit === null) {
                return;
            }
            DatabaseGuard::statement($sql, $on->getDriverName());
            DatabaseGuard::values($sql, $on->getDriverName(), $on->prepareBindings($bindings), static function (string $question, array $values) use ($sql, $on): array {
                $reads = $on->transactionLevel() === 0 && preg_match('/^\s*select\b/i', $sql) === 1;
                return (new Question($reads ? $on->getReadPdo() : $on->getPdo()))($question, $values);
            });
            $visit->announced = $sql;
        });
    }
}
