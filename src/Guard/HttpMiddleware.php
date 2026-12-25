<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Visit;

/**
 * For Guzzle: $stack->push(new HttpMiddleware()). Laravel's Http client gets it by itself. It stands inside Guzzle's own redirect
 * step, so each address a site sends the app on to is judged as well.
 */
final class HttpMiddleware
{
    public function __invoke(callable $handler): \Closure
    {
        return static function (object $request, array $options) use ($handler): mixed {
            $visit = Visit::current();
            // a site the user named may have sent the app on
            $followed = ($options['__redirect_count'] ?? 0) > 0 && $visit?->calledOut === true;
            $place = HostGuard::checkUrl((string) $request->getUri(), $followed);
            if ($place !== null) {
                $visit->calledOut = true;
                [$host, $port, $addresses] = $place;
                if ($addresses !== [] && filter_var($host, FILTER_VALIDATE_IP) === false && defined('CURLOPT_RESOLVE') && empty($options['proxy'])) {
                    $options['curl'][CURLOPT_RESOLVE] = [...$options['curl'][CURLOPT_RESOLVE] ?? [], "$host:$port:" . implode(',', array_map(
                        static fn (string $address): string => str_contains($address, ':') ? "[$address]" : $address,
                        $addresses,
                    ))];
                }
            }
            return $handler($request, $options);
        };
    }
}
