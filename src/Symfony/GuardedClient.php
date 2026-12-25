<?php

declare(strict_types=1);

namespace Wiqa\Symfony;

use Symfony\Component\HttpClient\AsyncDecoratorTrait;
use Symfony\Component\HttpClient\Response\AsyncContext;
use Symfony\Component\HttpClient\Response\AsyncResponse;
use Symfony\Contracts\HttpClient\ChunkInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;
use Symfony\Contracts\Service\ResetInterface;
use Wiqa\Guard\HostGuard;
use Wiqa\Visit;

/**
 * Symfony's HTTP client, with a look at where a request leads. When the visitor named the host, each redirect is a request of its
 * own, so that the next address is judged before anything is sent there.
 */
final class GuardedClient implements HttpClientInterface, ResetInterface
{
    use AsyncDecoratorTrait;

    public const MOST_REDIRECTS = 20;
    private const ABOUT_BODY = ['content-type', 'content-length', 'transfer-encoding'];
    private const SECRET = ['authorization', 'cookie', 'host'];

    private const TOGETHER = ['query', 'resolve', 'extra'];
    private const SIGNED = ['auth_basic', 'auth_bearer', 'auth_ntlm'];

    private int $redirects;
    /** @var array<string, mixed> kept here and not in the client below, which would send them to every site it is led to */
    private array $defaults = [];

    public function __construct(HttpClientInterface $client, int $redirects = self::MOST_REDIRECTS)
    {
        $this->client = $client;
        $this->redirects = $redirects;
    }

    /** @param array<string, mixed> $options */
    public function withOptions(array $options): static
    {
        $this->client->withOptions($options); // says what is wrong with them
        $clone = clone $this;
        $clone->defaults = $this->merged($options);
        return $clone;
    }

    /** @param array<string, mixed> $options */
    public function request(string $method, string $url, array $options = []): ResponseInterface
    {
        $options = $this->merged($options);
        $target = self::target($url, $options['base_uri'] ?? null);
        $place = Visit::current() === null ? null : HostGuard::checkUrl($target, false, self::fixed($target, $options));
        if ($place === null) {
            return new AsyncResponse($this->client, $method, $url, $options);
        }
        $most = $options['max_redirects'] ?? $this->redirects;
        $options = ['max_redirects' => 0] + self::pinned($place, $options);
        return new AsyncResponse($this->client, $method, $url, $options, self::follow($method, $target, $options, $most));
    }

    /**
     * @param array<string, mixed> $options
     * @return \Closure(ChunkInterface, AsyncContext): \Generator
     */
    private static function follow(string $method, string $from, array $options, int $most): \Closure
    {
        unset($options['base_uri'], $options['query']); // where a site sends the app is a whole address
        $count = 0;
        return static function (ChunkInterface $chunk, AsyncContext $context) use (&$method, $from, &$options, &$count, $most): \Generator {
            if ($chunk->getError() !== null || $chunk->isTimeout() || !$chunk->isFirst()) {
                yield $chunk;
                return;
            }
            $status = $context->getStatusCode();
            $to = $status >= 300 && $status < 400 && $count < $most ? $context->getInfo('redirect_url') : null;
            if ($to === null) {
                $context->passthru();
                yield $chunk;
                return;
            }
            $place = HostGuard::checkUrl($to, true, self::fixed($to, $options));
            if ($status === 303 || ($method === 'POST' && $status < 303)) {
                $method = $method === 'HEAD' ? 'HEAD' : 'GET';
                unset($options['body'], $options['json']);
                $options['headers'] = self::without(self::ABOUT_BODY, $options['headers'] ?? []);
            }
            if (self::origin($to) !== self::origin($from)) {
                $options = array_diff_key($options, array_flip(self::SIGNED));
                $options['headers'] = ['Authorization' => [], 'Cookie' => []] + self::without(self::SECRET, $options['headers'] ?? []);
            }
            $context->setInfo('redirect_count', ++$count);
            $context->replaceRequest($method, $to, $place === null ? $options : self::pinned($place, $options));
        };
    }

    /**
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    private function merged(array $options): array
    {
        $defaults = $this->defaults;
        if (array_intersect_key($options, array_flip(self::SIGNED)) !== []) {
            $defaults = array_diff_key($defaults, array_flip(self::SIGNED));
        }
        foreach (self::TOGETHER as $name) {
            if (isset($options[$name], $defaults[$name])) {
                $options[$name] += $defaults[$name];
            }
        }
        if (isset($options['headers'], $defaults['headers'])) {
            $given = [];
            foreach ($options['headers'] as $name => $value) {
                $given[] = strtolower(trim(is_int($name) ? explode(':', (string) $value, 2)[0] : $name));
            }
            $options['headers'] = array_merge(self::without($given, $defaults['headers']), [...$options['headers']]);
        }
        return $options + $defaults;
    }

    private static function target(string $url, mixed $base): string
    {
        if (preg_match('~^[a-z][a-z0-9+.-]*:~i', $url) === 1 || !is_string($base)) {
            return $url;
        }
        return preg_match('~^[\\\\/]{2}~', $url) === 1 ? explode(':', $base, 2)[0] . ":$url" : $base;
    }

    /** @param array<string, mixed> $options */
    private static function fixed(string $url, array $options): ?string
    {
        $host = strtolower((string) parse_url($url, PHP_URL_HOST));
        $address = array_change_key_case($options['resolve'] ?? [])[$host] ?? null;
        return is_string($address) && $address !== '' ? $address : null;
    }

    /**
     * Connects to the address that was judged: the name may lead elsewhere when it is asked for again.
     *
     * @param array{string, int, list<string>} $place
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    private static function pinned(array $place, array $options): array
    {
        [$host, , $addresses] = $place;
        if ($addresses === [] || filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return $options;
        }
        return ['resolve' => ($options['resolve'] ?? []) + [$host => $addresses[0]]] + $options;
    }

    private static function origin(string $url): string
    {
        $parts = parse_url($url);
        return strtolower(($parts['scheme'] ?? '') . '://' . ($parts['host'] ?? '')) . ':' . ($parts['port'] ?? '');
    }

    /**
     * @param list<string> $names
     * @param iterable<int|string, mixed> $headers as the client takes them: by name, or "Name: value"
     * @return array<int|string, mixed>
     */
    private static function without(array $names, iterable $headers): array
    {
        $kept = [];
        foreach ($headers as $name => $value) {
            $called = is_int($name) ? explode(':', (string) $value, 2)[0] : $name;
            if (!in_array(strtolower(trim($called)), $names, true)) {
                $kept[$name] = $value;
            }
        }
        return $kept;
    }
}
