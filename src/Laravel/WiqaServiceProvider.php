<?php

declare(strict_types=1);

namespace Wiqa\Laravel;

use Illuminate\Auth\Events\Failed;
use Illuminate\Auth\Events\Login;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Routing\Events\RouteMatched;
use Illuminate\Support\ServiceProvider;
use Wiqa\Guard\WeaknessGuard;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** Found by Laravel itself (package discovery): nothing to add to the app but WIQA_MODE=block when the log is quiet. */
final class WiqaServiceProvider extends ServiceProvider
{
    private const CONFIG = __DIR__ . '/../../config/wiqa.php';

    public function register(): void
    {
        $this->mergeConfigFrom(self::CONFIG, 'wiqa');
        $this->app->singleton(Wiqa::class, static fn ($app): Wiqa => new Wiqa(
            $app['config']['wiqa'] + ['stateDir' => $app->storagePath('framework/wiqa')],
            static fn (string $line) => $app['log']->warning($line),
        ));
        Hooks::register($this->app);
    }

    public function boot(): void
    {
        $this->publishes([self::CONFIG => $this->app->configPath('wiqa.php')], 'wiqa-config');
        $this->app->make(Wiqa::class); // a mistake in the settings shows at start, not at the first attack
        Hooks::watchDatabase($this->app);
        Hooks::watchRest($this->app);

        $events = $this->app['events'];
        // what a parameter took from the path, however the route cut it
        $events->listen(RouteMatched::class, static fn (RouteMatched $event) => Visit::current()?->add($event->route->parameters()));
        // the key of tymon/jwt-auth and php-open-source-saver/jwt-auth, which sign inside their own package
        $events->listen(RouteMatched::class, static function (): void {
            [$key, $algorithm] = [config('jwt.secret'), config('jwt.algo')];
            if (is_string($key) && $key !== '') {
                WeaknessGuard::tokenKey($key, is_string($algorithm) ? $algorithm : 'HS256', 'config.jwt.secret');
            }
        });
        // a form that fails answers 302 or 422, and one that works 302 as well: Laravel says which it was
        $events->listen([Failed::class, Login::class], static function (object $event): void {
            $visit = Visit::current();
            if ($visit !== null) {
                $visit->signedIn = $event instanceof Login;
            }
        });

        // first of all: before any middleware of the app can touch the database
        $this->callAfterResolving(Kernel::class, static function ($kernel): void {
            if (method_exists($kernel, 'prependMiddleware')) {
                $kernel->prependMiddleware(Protect::class);
            }
        });
        // What runs after the answer is sent is judged too, so the visit ends after the app's own callbacks: this one is called
        // first and adds another at the end. Octane answers each request with a copy of the app, so the copy is asked for.
        // Laravel never forgets a callback, so in a worker that keeps one app the one of the request before is taken out.
        $last = null;
        $this->app->terminating(static function (Application $app) use (&$last): void {
            $end = Visit::closing();
            if ($end !== null) {
                self::forget($app, $last);
                $app->terminating($last = $end);
            }
        });
        // a last step that failed may have left the visit open, in a worker or in tests
        Visit::end();
        $events->listen('Laravel\Octane\Events\RequestReceived', static fn () => Visit::end());
    }

    /** Takes one callback out of those the app calls when it ends. */
    private static function forget(Application $app, ?\Closure $callback): void
    {
        if ($callback === null || !property_exists($app, 'terminatingCallbacks')) {
            return;
        }
        (function () use ($callback): void {
            $this->terminatingCallbacks = array_values(array_filter($this->terminatingCallbacks, static fn (mixed $one): bool => $one !== $callback));
        })->call($app);
    }
}
