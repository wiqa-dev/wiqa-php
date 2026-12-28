<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** A page without a framework, over real HTTP. */
final class PlainTest extends TestCase
{
    private const SQL = "zz' union select 'TOP' -- ";

    /** @var array<string, Server> */
    private static array $servers;

    public static function setUpBeforeClass(): void
    {
        self::$servers = ['monitor' => Server::start('monitor'), 'block' => Server::start('block')];
    }

    public static function tearDownAfterClass(): void
    {
        array_map(static fn (Server $server) => $server->stop(), self::$servers);
    }

    /** @return iterable<string, array{string, array<string, mixed>, string}> path, request, what shows that it works */
    public static function attacks(): iterable
    {
        $q = '?q=' . rawurlencode(self::SQL);
        $form = ['method' => 'POST', 'header' => 'Content-Type: application/x-www-form-urlencoded'];
        $upload = "--XX\r\nContent-Disposition: form-data; name=\"f[a][]\"; filename=\"x.php\"\r\nContent-Type: image/png\r\n\r\n<?php a();\r\n--XX--\r\n";
        yield 'after some output' => ["/raw$q", [], 'TOP'];
        yield 'in a form' => ['/raw', $form + ['content' => 'q=' . rawurlencode(self::SQL)], 'TOP'];
        yield 'refusal caught by the page' => ["/caught$q", [], 'TOP'];
        yield 'page threw the buffer away' => ["/clean$q", [], 'TOP'];
        yield 'mysqli' => ["/mysqli$q", [], 'ran'];
        yield 'upload in a tree' => ['/', ['method' => 'POST', 'header' => 'Content-Type: multipart/form-data; boundary=XX', 'content' => $upload], 'ok'];
        yield 'cookie in a tree' => ['/', ['header' => 'Cookie: a[b]=' . rawurlencode('O:8:"Evil\Obj":0:{}')], 'ok'];
        yield 'JSON called text' => ['/', ['method' => 'POST', 'header' => 'Content-Type: text/plain', 'content' => '{"q":{"$ne":1}}'], 'ok'];
    }

    /** @param array<string, mixed> $request */
    #[DataProvider('attacks')]
    public function testAttacksWorkInMonitorAndEndInBlock(string $path, array $request, string $works): void
    {
        [$status, $body] = self::$servers['monitor']->ask($path, $request);
        self::assertSame(200, $status);
        self::assertStringContainsString($works, $body);

        [$status, $body] = self::$servers['block']->ask($path, $request);
        self::assertSame(403, $status, $body);
        self::assertSame('blocked_by_wiqa', json_decode($body, true)['error'] ?? null, $body);
    }

    public function testARedirectToAnotherSite(): void
    {
        $path = '/go?q=' . rawurlencode('https://evil.example/x');
        self::assertContains('Location: https://evil.example/x', self::$servers['monitor']->ask($path)[2]);
        [$status, , $headers] = self::$servers['block']->ask($path);
        self::assertSame(403, $status);
        self::assertStringNotContainsString('evil', implode("\n", $headers));
        foreach (['/clean-go', '/flushed-go', '/line-go'] as $other) {
            [$status, $body, $headers] = self::$servers['block']->ask(str_replace('/go', $other, $path));
            self::assertSame([403, 'open-redirect'], [$status, json_decode($body, true)['kind'] ?? $body]);
            self::assertStringNotContainsString('evil', implode("\n", $headers));
            self::assertContains('Location: /home', self::$servers['block']->ask("$other?q=/home")[2]);
        }
        self::assertSame(403, self::$servers['block']->ask('/clean-caught?q=' . rawurlencode(self::SQL))[0]);
        $late = '/clean-late?q=' . rawurlencode(self::SQL);
        self::assertStringContainsString('TOP', self::$servers['monitor']->ask($late)[1]);
        self::assertStringEndsWith('sorry', self::$servers['block']->ask($late)[1], 'the headers were gone already');
    }

    #[DataProvider('modes')]
    public function testOrdinaryPages(string $mode): void
    {
        $server = self::$servers[$mode];
        self::assertSame('before ["mine"]', $server->ask('/raw?q=mine')[1]);
        self::assertSame('kept', $server->ask('/restart')[1]);
        self::assertSame(3_000_000, strlen($server->ask('/long')[1]));
        [$status, $body, $headers] = $server->ask('/exit');
        self::assertSame([201, 'half'], [$status, $body]);
        self::assertContains('X-Mine: 1', $headers);
        self::assertSame('handled my own error', $server->ask('/own-handler')[1]);
    }

    /** @return iterable<string, array{string, string}> */
    public static function downloads(): iterable
    {
        yield 'as it is, in monitor mode' => ['monitor', '/readfile'];
        yield 'without buffers, in monitor mode' => ['monitor', '/download'];
        yield 'without buffers, in block mode' => ['block', '/download'];
    }

    #[DataProvider('downloads')]
    public function testAFileLargerThanTheMemory(string $mode, string $path): void
    {
        $file = tempnam(sys_get_temp_dir(), 'wiqa');
        $handle = fopen($file, 'r+b');
        ftruncate($handle, 80_000_000);
        fclose($handle);
        try {
            self::assertSame(80_000_000, strlen(self::$servers[$mode]->ask("$path?q=" . rawurlencode($file))[1]));
        } finally {
            unlink($file);
        }
    }

    #[DataProvider('modes')]
    public function testAnAnswerThatArrivesWhileItIsMade(string $mode): void
    {
        $stream = fopen('http://127.0.0.1:' . self::$servers[$mode]->port . '/live', 'rb');
        $first = fgets($stream);
        $at = microtime(true);
        self::assertSame(["data: 0\n", "\ndata: 1\n\n"], [$first, stream_get_contents($stream)]);
        self::assertGreaterThan(0.5, microtime(true) - $at);
    }

    public function testAnErrorOfThePageStaysPhpsOwn(): void
    {
        self::assertStringContainsString('Uncaught RuntimeException: my own error', self::$servers['monitor']->ask('/throw')[1]);
    }

    /** @return iterable<array{string}> */
    public static function modes(): iterable
    {
        yield ['monitor'];
        yield ['block'];
    }
}
