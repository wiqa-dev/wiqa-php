<?php

declare(strict_types=1);

namespace Wiqa\Tests\Symfony;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpClient\CurlHttpClient;
use Symfony\Component\HttpClient\NativeHttpClient;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Symfony\GuardedClient;
use Wiqa\Tests\Server;
use Wiqa\Wiqa;

/** Redirects over real connections. The first host is a public name to Wiqa, and the test's own server to the client. */
final class ClientTest extends TestCase
{
    private static Server $server;

    public static function setUpBeforeClass(): void
    {
        self::$server = Server::start('monitor');
    }

    public static function tearDownAfterClass(): void
    {
        self::$server->stop();
    }

    /** @return iterable<string, array{HttpClientInterface}> */
    public static function clients(): iterable
    {
        yield 'native' => [new NativeHttpClient()];
        if (extension_loaded('curl')) {
            yield 'curl' => [new CurlHttpClient()];
        }
    }

    /**
     * @param array<string, mixed> $options
     * @return array{int, string, array<string, mixed>}
     */
    private function fetch(HttpClientInterface $client, string $method, string $url, array $options = [], string $mode = 'block'): array
    {
        $wiqa = new Wiqa(['mode' => $mode, 'stateDir' => null], static fn (string $line): bool => true);
        $visit = $wiqa->begin(static fn (): Facts => new Facts(query: ['url' => $url], target: '/'));
        try {
            $response = (new GuardedClient($client))->request($method, $url, $options + ['resolve' => ['site.example' => '127.0.0.1', 'other.example' => '127.0.0.1']]);
            return [$response->getStatusCode(), $response->getContent(false), $response->getInfo()];
        } finally {
            $visit->leave();
        }
    }

    private static function to(string $target, int $status = 302, string $host = 'site.example'): string
    {
        return "http://$host:" . self::$server->port . "/to?status=$status&url=" . rawurlencode($target);
    }

    #[DataProvider('clients')]
    public function testARedirectIntoTheServersOwnNetwork(HttpClientInterface $client): void
    {
        $url = self::to('http://127.0.0.1:' . self::$server->port . '/sent');
        self::assertSame(200, $this->fetch($client, 'GET', $url, mode: 'monitor')[0]);
        try {
            $this->fetch($client, 'GET', $url);
            self::fail('followed');
        } catch (TransportExceptionInterface $error) { // Symfony wraps whatever ends a request on its way
            self::assertInstanceOf(Blocked::class, $error->getPrevious());
        }
    }

    #[DataProvider('clients')]
    public function testOptionsGivenBefore(HttpClientInterface $client): void
    {
        $port = self::$server->port;
        $visit = (new Wiqa(['mode' => 'block', 'stateDir' => null], static fn (string $line): bool => true))
            ->begin(static fn (): Facts => new Facts(query: ['url' => "http://127.0.0.1:$port/", 'to' => self::to("http://other.example:$port/sent")], target: '/'));
        try {
            $guarded = (new GuardedClient($client))->withOptions(['auth_bearer' => 'abc', 'headers' => ['X-Mine' => 'yes', 'X-Other' => '1'], 'resolve' => ['site.example' => '127.0.0.1', 'other.example' => '127.0.0.1']]);
            [, $headers] = json_decode($guarded->request('GET', self::to("http://other.example:$port/sent"), ['headers' => ['x-other: 2']])->getContent(), true);
            $headers = array_change_key_case($headers);
            self::assertSame(['yes', '2', false], [$headers['x-mine'], $headers['x-other'], isset($headers['authorization'])]);
            $this->expectException(Blocked::class);
            $guarded->withOptions(['base_uri' => "http://127.0.0.1:$port/"])->request('GET', 'sent');
        } finally {
            $visit->leave();
        }
    }

    #[DataProvider('clients')]
    public function testOrdinaryRedirectsAreFollowedLikeTheClientDoes(HttpClientInterface $client): void
    {
        $secret = ['auth_bearer' => 'abc', 'headers' => ['Cookie' => 'c=1', 'X-Mine' => 'yes'], 'body' => 'a=b'];
        foreach ([[302, 'site.example'], [307, 'site.example'], [303, 'other.example'], [307, 'other.example']] as [$status, $host]) {
            $url = self::to("http://$host:" . self::$server->port . '/sent', $status);
            [$code, $body, $info] = $this->fetch($client, 'POST', $url, $secret);
            $plain = $client->request('POST', $url, $secret + ['resolve' => ['site.example' => '127.0.0.1', 'other.example' => '127.0.0.1']]);
            self::assertSame([200, 1], [$code, $info['redirect_count']]);
            self::assertSame($this->shape($plain->getContent()), $this->shape($body), "$status to $host");
        }
    }

    #[DataProvider('clients')]
    public function testABodyThatIsReadWhileItIsSent(HttpClientInterface $client): void
    {
        $url = self::to('http://site.example:' . self::$server->port . '/sent', 307);
        $file = fopen('php://temp', 'w+b');
        fwrite($file, 'skipped, sent');
        fseek($file, 9);
        $pieces = ['one ', 'two'];
        $made = static function (int $size) use (&$pieces): string {
            return array_shift($pieces) ?? '';
        };
        $generator = (static function (): \Generator {
            yield 'one ';
            yield 'two';
        })();
        foreach ([['sent', $file], ['one two', $made], ['one two', $generator]] as [$text, $body]) {
            self::assertSame($text, json_decode($this->fetch($client, 'POST', $url, ['body' => $body])[1], true)[2]);
        }
        $body = array_fill(0, 9, str_repeat('x', 900_000));
        $this->expectException(TransportExceptionInterface::class);
        $this->fetch($client, 'POST', $url, ['body' => (static fn (): \Generator => yield from $body)()]);
    }

    #[DataProvider('clients')]
    public function testANameAndPasswordInTheAddress(HttpClientInterface $client): void
    {
        foreach (['site.example' => 'Basic ' . base64_encode('u:p w'), 'other.example' => null] as $host => $expected) {
            $url = str_replace('http://site', 'http://u:p%20w@site', self::to("http://$host:" . self::$server->port . '/sent'));
            $headers = array_change_key_case(json_decode($this->fetch($client, 'GET', $url)[1], true)[1]);
            self::assertSame($expected, $headers['authorization'] ?? null);
        }
    }

    #[DataProvider('clients')]
    public function testNoMoreRedirectsThanTheAppWants(HttpClientInterface $client): void
    {
        $url = self::to(self::to('http://site.example:' . self::$server->port . '/sent'));
        self::assertSame(200, $this->fetch($client, 'GET', $url)[0]);
        self::assertSame(302, $this->fetch($client, 'GET', $url, ['max_redirects' => 1])[0]);
        self::assertSame(302, $this->fetch($client, 'GET', $url, ['max_redirects' => 0])[0]);
    }

    #[DataProvider('clients')]
    public function testTheQueryIsNotAddedAgain(HttpClientInterface $client): void
    {
        $url = 'http://site.example:' . self::$server->port . '/to';
        [$status, , $info] = $this->fetch($client, 'GET', $url, ['query' => ['status' => 302, 'url' => 'http://site.example:' . self::$server->port . '/sent']]);
        self::assertSame(200, $status);
        self::assertStringEndsWith('/sent', $info['url']);
    }

    /** @return array{string, array<string, string>, string} the method, the headers that matter and the body */
    private function shape(string $sent): array
    {
        [$method, $headers, $body] = json_decode($sent, true);
        $headers = array_intersect_key(array_change_key_case($headers), array_flip(['authorization', 'cookie', 'x-mine', 'host', 'content-type']));
        ksort($headers);
        return [$method, $headers, $body];
    }
}
