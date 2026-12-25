<?php

declare(strict_types=1);

namespace Wiqa\Symfony;

use Symfony\Component\HttpClient\AsyncDecoratorTrait;
use Symfony\Component\HttpClient\Exception\TransportException;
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
    use AsyncDecoratorTrait {
        withOptions as private with;
    }

    public const MOST_REDIRECTS = 20;
    private const ABOUT_BODY = ['content-type', 'content-length', 'transfer-encoding'];
    private const SECRET = ['authorization', 'cookie', 'host'];
    private const SIGNED = ['auth_basic', 'auth_bearer', 'auth_ntlm'];
    /** Where a request leads depends on these, wherever they were given. */
    private const LEADING = ['base_uri', 'resolve', 'auth_basic', 'auth_bearer', 'auth_ntlm'];
    private const PIECE = 16_372;
    /** So much of a body that is made while it is sent is kept, to send it again. */
    private const MOST_KEPT = 8_000_000;

    private int $redirects;
    /** @var array<string, mixed> what the client below was given before and does not tell */
    private array $known = [];

    public function __construct(HttpClientInterface $client, int $redirects = self::MOST_REDIRECTS)
    {
        $this->client = $client;
        $this->redirects = $redirects;
    }

    /** @param array<string, mixed> $options */
    public function withOptions(array $options): static
    {
        $clone = $this->with($options);
        $clone->redirects = $options['max_redirects'] ?? $this->redirects;
        $given = array_intersect_key($options, array_flip(self::LEADING));
        $clone->known = ['resolve' => ($given['resolve'] ?? []) + ($this->known['resolve'] ?? [])] + $given + $this->known;
        return $clone;
    }

    /** @param array<string, mixed> $options */
    public function request(string $method, string $url, array $options = []): ResponseInterface
    {
        $known = ['resolve' => ($options['resolve'] ?? []) + ($this->known['resolve'] ?? [])] + $options + $this->known;
        $target = self::target($url, $known['base_uri'] ?? null);
        $place = Visit::current() === null ? null : HostGuard::checkUrl($target, false, self::fixed($target, $known));
        if ($place === null) {
            return new AsyncResponse($this->client, $method, $url, $options);
        }
        $most = $options['max_redirects'] ?? $this->redirects;
        $options = ['max_redirects' => 0] + self::pinned($place, $options);
        [$options, $again] = self::repeatable($options);
        return new AsyncResponse($this->client, $method, $url, $options, self::follow($method, $target, $options, $known, $again, $most));
    }

    /**
     * @param array<string, mixed> $options
     * @param array<string, mixed> $known the same with those given before
     * @param \Closure(): mixed $again gives the body once more
     * @return \Closure(ChunkInterface, AsyncContext): \Generator
     */
    private static function follow(string $method, string $from, array $options, array $known, \Closure $again, int $most): \Closure
    {
        unset($options['base_uri'], $options['query']); // where a site sends the app is a whole address
        $user = parse_url($from, PHP_URL_USER);
        if (is_string($user) && array_filter(array_intersect_key($known, array_flip(self::SIGNED))) === []) {
            $options['auth_basic'] = rawurldecode($user) . ':' . rawurldecode((string) parse_url($from, PHP_URL_PASS));
        }
        $count = 0;
        return static function (ChunkInterface $chunk, AsyncContext $context) use (&$method, $from, &$options, $known, $again, &$count, $most): \Generator {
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
            $place = HostGuard::checkUrl($to, true, self::fixed($to, $known));
            if ($status === 303 || ($method === 'POST' && $status < 303)) {
                $method = $method === 'HEAD' ? 'HEAD' : 'GET';
                $options = ['body' => '', 'json' => null] + $options;
                $options['headers'] = array_fill_keys(self::ABOUT_BODY, []) + self::without(self::ABOUT_BODY, $options['headers'] ?? []);
            } elseif (isset($options['body']) && $options['body'] !== '') {
                $options['body'] = $again();
            }
            if (self::origin($to) !== self::origin($from)) {
                // null and [] stand against those the client below was given before
                $options = array_fill_keys(array_keys(array_intersect_key($options + $known, array_flip(self::SIGNED))), null) + $options;
                $options['headers'] = ['Authorization' => [], 'Cookie' => []] + self::without(self::SECRET, $options['headers'] ?? []);
            }
            $context->setInfo('redirect_count', ++$count);
            $context->replaceRequest($method, $to, $place === null ? $options : self::pinned($place, $options));
        };
    }

    /**
     * A body that is read only once, in a form that can be sent again: some redirects ask for the same request elsewhere.
     *
     * @param array<string, mixed> $options
     * @return array{array<string, mixed>, \Closure(): mixed}
     */
    private static function repeatable(array $options): array
    {
        $body = $options['body'] ?? null;
        $lost = static fn (): never => throw new TransportException('The body cannot be sent again to where the site redirects.');
        if (is_resource($body)) {
            $place = stream_get_meta_data($body)['seekable'] ? ftell($body) : false;
            return [$options, static fn (): mixed => $place !== false && fseek($body, $place) === 0 ? $body : $lost()];
        }
        if (!$body instanceof \Closure && !$body instanceof \Traversable) {
            return [$options, static fn (): mixed => $body];
        }
        $kept = '';
        $options['body'] = (static function () use ($body, &$kept): \Generator {
            foreach (self::pieces($body) as $piece) {
                $kept = $kept === null || strlen($kept) + strlen($piece) > self::MOST_KEPT ? null : $kept . $piece;
                yield $piece;
            }
        })();
        return [$options, static function () use (&$kept, $options, $lost): string {
            return $kept === null || $options['body']->valid() ? $lost() : $kept;
        }];
    }

    /** @return iterable<string> */
    private static function pieces(\Closure|\Traversable $body): iterable
    {
        if ($body instanceof \Closure && !(new \ReflectionFunction($body))->isGenerator()) {
            while (($piece = $body(self::PIECE)) !== '') {
                yield $piece;
            }
            return;
        }
        yield from $body instanceof \Closure ? $body(self::PIECE) : $body;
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
