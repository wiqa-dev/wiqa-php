<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhp;
use PHPUnit\Framework\TestCase;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Native\Watch;
use Wiqa\SentFile;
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
    private ?string $dir = null;

    protected function tearDown(): void
    {
        Visit::end();
        if ($this->dir !== null && is_dir($this->dir)) {
            array_map(unlink(...), glob("$this->dir/{,.}[!.]*", GLOB_BRACE) ?: []);
            @rmdir($this->dir);
        }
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

    /** @return iterable<string, array{Facts, string}> what was sent, and the text that is read */
    public static function objects(): iterable
    {
        $object = 'O:' . strlen(Shop::class) . ':"' . Shop::class . '":0:{}'; // not made here: the class would be loaded before anyone watches
        $private = "O:3:\"Abc\":1:{s:6:\"\0Abc\0x\";i:1;}";
        yield 'as sent' => [new Facts(query: ['d' => $object]), $object];
        yield 'with private fields' => [new Facts(body: ['d' => base64_encode($private)]), $private];
        yield 'a part of a cookie' => [new Facts(cookies: ['d' => "1|$object|x"]), $object];
        yield 'hex' => [new Facts(body: ['a' => ['d' => bin2hex($object)]]), $object];
        yield 'base64 twice' => [new Facts(body: ['d' => base64_encode(base64_encode($object))]), $object];
        yield 'compressed' => [new Facts(body: ['d' => base64_encode((string) gzcompress($object))]), $object];
        yield 'a file' => [new Facts(files: [self::sentFile("$object\n")]), $object];
    }

    private static function sentFile(string $text): SentFile
    {
        return new SentFile('f', 'a.txt', 'text/plain', null, static function () use ($text): mixed {
            $stream = fopen('php://memory', 'w+b');
            fwrite($stream, $text);
            rewind($stream);
            return $stream;
        });
    }

    private function visited(string $mode, Facts $facts): Shop
    {
        Visit::end();
        $this->dir ??= sys_get_temp_dir() . '/wiqa-native-' . bin2hex(random_bytes(6)); // what is said once a day is said anew
        (new Wiqa(['mode' => $mode, 'stateDir' => $this->dir], function (string $line): void {
            $this->log[] = $line;
        }))->begin(static fn (): Facts => $facts);
        return new Shop();
    }

    #[DataProvider('objects')]
    public function testObjectsTheVisitorSentAreNotMade(Facts $facts, string $text): void
    {
        self::assertNotFalse($this->visited('monitor', $facts)->made($text));
        self::assertStringContainsString('unsafe-deserialization / unserialize', implode("\n", $this->log));
        $shop = $this->visited('block', $facts);
        self::assertInstanceOf(\__PHP_Incomplete_Class::class, $shop->made($text, ['allowed_classes' => false])); // the app says that none is made
        $this->expectException(Blocked::class);
        $shop->made($text);
    }

    public function testTheAppsOwnTextsAreRead(): void
    {
        $shop = $this->visited('block', new Facts(body: ['name' => 'محمد', 'list' => serialize(['a' => 1])]));
        self::assertEquals(new Shop(), $shop->made(serialize(new Shop())));
        self::assertSame(['a' => 1], $shop->made(serialize(['a' => 1])));
        Visit::end();
        self::assertEquals(new Shop(), (new Shop())->made(serialize(new Shop()))); // outside a request
        self::assertSame([], $this->log);
    }

    public function testAPasswordKeptInAFastHashIsLogged(): void
    {
        $shop = $this->visited('block', new Facts(body: ['email' => 'a@b.c', 'password' => 'my cat 7', 'otp' => '123456']));
        self::assertSame([md5('my cat 7'), sha1('saltmy cat 7'), hash('md5', 'my cat 7'), hash('sha256', 'my cat 7')], $shop->hashed('my cat 7'));
        self::assertCount(2, $this->log); // md5 and sha1, each once
        self::assertStringContainsString('weak-password-hash', $this->log[0]);
        self::assertStringNotContainsString('my cat 7', implode($this->log));
        $this->log = [];
        $shop->hashed('123456');
        $shop->hashed('/report.pdf');
        self::assertSame([], $this->log);
    }

    public function testATokenSignedWithAKeyPeopleGuessIsLogged(): void
    {
        $token = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjF9';
        $shop = $this->visited('block', new Facts());
        self::assertSame(hash_hmac('sha256', $token, 'secret'), $shop->signed($token, 'secret'));
        $shop->signed($token, 'a-short-one-9');
        self::assertCount(2, $this->log);
        self::assertStringContainsString('jwt-misuse', $this->log[0]);
        self::assertStringContainsString('well-known-secret', $this->log[0]);
        self::assertStringContainsString('short-secret', $this->log[1]);
        self::assertStringNotContainsString('a-short-one-9', implode($this->log));
        $shop->signed($token, str_repeat('k9', 16));
        $shop->signed('a webhook of a shop', 'secret');
        self::assertCount(2, $this->log);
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
