<?php

declare(strict_types=1);

namespace Wiqa\Tests\Symfony;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Wiqa\Blocked;
use Wiqa\Tests\Server;
use Wiqa\Visit;

final class SymfonyTest extends TestCase
{
    private const SQL = "zz' union select 'TOP' -- ";

    private static string $dir;
    private static Server $server;

    public static function setUpBeforeClass(): void
    {
        self::$dir = sys_get_temp_dir() . '/wiqa-symfony-' . bin2hex(random_bytes(5));
        self::$server = Server::start('monitor');
    }

    public static function tearDownAfterClass(): void
    {
        self::$server->stop();
        (new Filesystem())->remove(self::$dir);
    }

    private function send(string $mode, Request $request): Response
    {
        $app = new App($mode, self::$dir);
        $response = $app->handle($request, HttpKernelInterface::MAIN_REQUEST, true);
        $app->terminate($request, $response);
        self::assertNull(Visit::running());
        $app->shutdown();
        while (set_exception_handler(null) !== null) { // Symfony leaves its own behind
        }
        return $response;
    }

    private static function get(string $path, string $q): Request
    {
        return Request::create("$path?q=" . rawurlencode($q));
    }

    /** @return iterable<string, array{Request|\Closure, string}> */
    public static function attacks(): iterable
    {
        yield 'sql' => [static fn (): Request => self::get('/raw', self::SQL), 'union'];
        yield 'request in a request' => [static fn (): Request => self::get('/inner', self::SQL), 'union'];
        yield 'template' => [static fn (): Request => self::get('/twig', "{{ 'to' ~ 'p' }}"), 'top'];
        yield 'connection' => [static fn (): Request => self::get('/fetch', 'http://127.0.0.1:' . self::$server->port . '/ok'), 'ok'];
        yield 'client with a scope' => [static fn (): Request => Request::create('/fetch?client=test.mine&q=' . rawurlencode('http://127.0.0.1:' . self::$server->port . '/ok')), 'ok'];
        yield 'at the door' => [static fn (): Request => Request::create('/raw?q[$ne]=1&q[x]='), ''];
        yield 'redirect' => [static fn (): Request => self::get('/go', 'https://evil.example/'), ''];
    }

    #[DataProvider('attacks')]
    public function testAttacksWorkInMonitorAndEndInBlock(\Closure $request, string $works): void
    {
        $response = $this->send('monitor', $request());
        self::assertNotSame(403, $response->getStatusCode());
        self::assertStringContainsString($works, (string) $response->getContent());

        $response = $this->send('block', $request());
        self::assertSame(403, $response->getStatusCode());
        self::assertSame('blocked_by_wiqa', json_decode((string) $response->getContent(), true)['error']);
    }

    public function testAStreamIsJudgedWhileItIsSent(): void
    {
        $sent = function (string $mode): string {
            $response = $this->send($mode, self::get('/stream', self::SQL));
            ob_start();
            try {
                $response->sendContent();
            } catch (Blocked) {
                echo 'refused';
            }
            return (string) ob_get_clean();
        };
        self::assertStringContainsString('union', $sent('monitor'));
        self::assertSame('refused', $sent('block'));
    }

    public function testOrdinaryRequestsAndAWatchedPath(): void
    {
        self::assertStringContainsString('mine', (string) $this->send('block', self::get('/raw', 'mine'))->getContent());
        self::assertSame('Hello Mona', $this->send('block', self::get('/twig', 'Mona'))->getContent());
        self::assertSame(200, $this->send('block', self::get('/watched', self::SQL))->getStatusCode());
        self::assertSame(404, $this->send('block', self::get('/none', 'x'))->getStatusCode());
    }

    public function testFailedLoginsAreCountedThoughTheyAnswer302(): void
    {
        $login = fn (): int => $this->send('block', Request::create('/login', 'POST', ['_username' => 'mona', '_password' => 'x'], server: ['REMOTE_ADDR' => '203.0.113.9']))->getStatusCode();
        self::assertSame([302, 302, 429], [$login(), $login(), $login()]);
    }
}
