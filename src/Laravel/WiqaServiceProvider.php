<?php

declare(strict_types=1);

namespace Wiqa\Laravel;

use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Database\Connection;
use Illuminate\Database\Events\ConnectionEstablished;
use Illuminate\Routing\Events\RouteMatched;
use Illuminate\Support\ServiceProvider;
use Wiqa\Guard\SqlGuard;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** Found by Laravel itself (package discovery): nothing to add to the app but WIQA_MODE=block when the log is quiet. */
final class WiqaServiceProvider extends ServiceProvider
{
    private const CONFIG = __DIR__ . '/../../config/wiqa.php';

    /** @var \WeakMap<Connection, true>|null one for the process: a connection outlives the app object under Octane */
    private static ?\WeakMap $watched = null;

    public function register(): void
    {
        $this->mergeConfigFrom(self::CONFIG, 'wiqa');
        $this->app->singleton(Wiqa::class, static fn ($app): Wiqa => new Wiqa(
            array_filter($app['config']['wiqa'], static fn (mixed $value): bool => $value !== null),
            static fn (string $line) => $app['log']->warning($line),
        ));
    }

    public function boot(): void
    {
        $this->publishes([self::CONFIG => $this->app->configPath('wiqa.php')], 'wiqa-config');
        $this->app->make(Wiqa::class); // a mistake in the settings shows at start, not at the first attack

        // a connection made later, or made again after the server dropped it, says so
        $this->app['events']->listen(ConnectionEstablished::class, static fn (ConnectionEstablished $event) => self::watch($event->connection));
        $this->callAfterResolving('db', static function ($manager): void {
            foreach ($manager->getConnections() as $connection) {
                self::watch($connection);
            }
        });

        // what a parameter took from the path, however the route cut it
        $this->app['events']->listen(RouteMatched::class, static fn (RouteMatched $event) => Visit::current()?->add($event->route->parameters()));

        // first of all: before any middleware of the app can touch the database
        $this->callAfterResolving(Kernel::class, static function ($kernel): void {
            if (method_exists($kernel, 'prependMiddleware')) {
                $kernel->prependMiddleware(Protect::class);
            }
        });
        // What runs after the answer is sent is judged too, so the visit ends after the app's own callbacks: this one is called
        // first and adds another at the end. Octane answers each request with a copy of the app, so the copy is asked for.
        $this->app->terminating(static function (Application $app): void {
            $end = Visit::closing();
            if ($end !== null) {
                $app->terminating($end);
            }
        });
        // a last step that failed may have left the visit open, in a worker or in tests
        Visit::end();
        $this->app['events']->listen('Laravel\Octane\Events\RequestReceived', static fn () => Visit::end());
    }

    private static function watch(Connection $connection): void
    {
        self::$watched ??= new \WeakMap();
        if (isset(self::$watched[$connection])) {
            return;
        }
        self::$watched[$connection] = true;
        $connection->beforeExecuting(static function (string $sql, array $bindings, Connection $on): void {
            SqlGuard::check($sql, $on->getDriverName());
        });
    }
}
