<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhp;
use PHPUnit\Framework\TestCase;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Native\Watch;
use Wiqa\Tests\Fixtures\Native\Own\Runner;
use Wiqa\Tests\Fixtures\Native\Shop;
use Wiqa\Tests\Fixtures\Native\Told\Reader;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** Calls of PHP's own functions in classes of the app, which say nothing about Wiqa. */
final class NativeTest extends TestCase
{
    private const NOTE = __DIR__ . '/Fixtures/Native/Shop.php';

    /** @var list<string> */
    private array $log = [];

    protected function tearDown(): void
    {
        Visit::end();
    }

    private function shop(string $mode, string ...$sent): Shop
    {
        Visit::end();
        (new Wiqa(['mode' => $mode], function (string $line): void {
            $this->log[] = $line;
        }))->begin(static fn (): Facts => new Facts(path: '/x', query: $sent, peer: '203.0.113.9'));
        return new Shop();
    }

    /** @return iterable<string, array{string, callable(Shop, string): mixed, string}> what was sent, the call, the kind */
    public static function attacks(): iterable
    {
        yield 'exec' => ['a & echo b', static fn (Shop $shop, string $sent): mixed => $shop->lines("echo $sent"), 'command-injection'];
        yield 'proc_open' => ['a & echo b', static fn (Shop $shop, string $sent): mixed => $shop->started("echo $sent"), 'command-injection'];
        yield 'file_get_contents' => ['../Shop.php', static fn (Shop $shop, string $sent): mixed => $shop->page(__DIR__ . "/Fixtures/Native/Told/$sent"), 'path-traversal'];
        yield 'named arguments' => ['../Shop.php', static fn (Shop $shop, string $sent): mixed => $shop->byName(__DIR__ . "/Fixtures/Native/Told/$sent"), 'path-traversal'];
        yield 'where a copy goes' => ['../x', static fn (Shop $shop, string $sent): mixed => $shop->kept(__DIR__ . "/none", __DIR__ . "/Fixtures/none/$sent"), 'path-traversal'];
        yield 'an address opened as a file' => ['http://127.0.0.1:9/', static fn (Shop $shop, string $sent): mixed => $shop->byName($sent), 'ssrf'];
        if (extension_loaded('curl')) {
            yield 'curl_init' => ['http://127.0.0.1:9/', static fn (Shop $shop, string $sent): mixed => $shop->fetched($sent, false), 'ssrf'];
            yield 'curl_setopt_array' => ['127.0.0.1:9', static fn (Shop $shop, string $sent): mixed => $shop->fetched("$sent/x", true), 'ssrf'];
            yield 'a file through curl' => ['file:///etc/passwd', static fn (Shop $shop, string $sent): mixed => $shop->fetched($sent, false), 'path-traversal'];
        }
    }

    #[DataProvider('attacks')]
    public function testAttacksAreJudgedWhereTheAppCalls(string $sent, callable $call, string $kind): void
    {
        set_error_handler(static fn (): bool => true, E_WARNING); // of files that do not exist
        try {
            $call($this->shop('monitor', $sent), $sent);
            self::assertStringContainsString("wiqa monitor $kind", $this->log[0] ?? '');
            $shop = $this->shop('block', $sent);
            $this->expectException(Blocked::class);
            $call($shop, $sent);
        } finally {
            restore_error_handler();
        }
    }

    public function testOrdinaryCallsAnswerAsPhpDoes(): void
    {
        $shop = $this->shop('block', 'tea', 'report.pdf', 'عصام');
        self::assertSame(['tea', ['tea'], 0], $shop->lines('echo tea'));
        self::assertSame('tea', $shop->started([PHP_BINARY, '-r', 'echo "tea";']));
        self::assertSame(\file_get_contents(self::NOTE), $shop->page(self::NOTE));
        self::assertSame('<?php', $shop->byName(self::NOTE));
        self::assertSame('own ../../etc/passwd', $shop->own());
        self::assertSame([], $this->log);
    }

    public function testOnlyWhatIsCalledWithoutABackslashIsReached(): void
    {
        $shop = $this->shop('block', '../Shop.php');
        self::assertStringStartsWith('<?php', $shop->around(__DIR__ . '/Fixtures/Native/Told/../Shop.php'));
        self::assertFalse(function_exists('Wiqa\Tests\Fixtures\Native\file'), 'a method is no call');
        self::assertFalse(function_exists('Wiqa\Tests\Fixtures\Native\unlink'), 'nobody calls it');
    }

    #[RequiresPhp('< 8.5.0')] // which says that the variable is on its way out
    public function testTheHeadersPhpLeavesBehindAreStillThere(): void
    {
        $server = Server::start('monitor');
        $this->shop('block', 'a & echo b');
        self::assertSame('HTTP/1.1 200 OK', (new Reader())->status("http://127.0.0.1:$server->port/"));
        $server->stop();
        $this->expectException(Blocked::class);
        (new Reader())->ran('echo a & echo b');
    }

    public function testFunctionsTheAppDeclaresItselfStayItsOwn(): void
    {
        $this->shop('block', '../Shop.php');
        self::assertSame('own x kept x', (new Runner())->ran('x'));
        $this->expectException(Blocked::class);
        (new Runner())->page(__DIR__ . '/Fixtures/Native/Told/../Shop.php');
    }

    public function testEveryFunctionCanBeWrapped(): void
    {
        Watch::prepare('<?php namespace Wiqa\Tests\Wrapped; function x() { ' . implode(' ', array_map(
            static fn (string $name): string => "$name(1);", array_keys(\Wiqa\Native\Calls::JUDGED))) . ' }', __DIR__);
        foreach (array_filter(array_keys(\Wiqa\Native\Calls::JUDGED), function_exists(...)) as $name) {
            $own = (new \ReflectionFunction($name))->getParameters();
            $ours = (new \ReflectionFunction("Wiqa\\Tests\\Wrapped\\$name"))->getParameters();
            foreach ($ours[0]->isVariadic() ? [] : $own as $i => $one) {
                self::assertSame([$one->getName(), $one->isPassedByReference(), $one->isOptional()], [$ours[$i]->getName(), $ours[$i]->isPassedByReference(), $ours[$i]->isOptional()], $name);
            }
        }
    }
}
