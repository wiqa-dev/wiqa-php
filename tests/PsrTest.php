<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use Nyholm\Psr7\Stream;
use Nyholm\Psr7\UploadedFile;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Wiqa\Blocked;
use Wiqa\Psr\Protect;
use Wiqa\Visit;
use Wiqa\Wiqa;

final class PsrTest extends TestCase
{
    /** @param callable(ServerRequestInterface): ResponseInterface $app */
    private function send(ServerRequestInterface $request, ?callable $app = null, string $mode = 'block'): ResponseInterface
    {
        $wiqa = new Wiqa(['mode' => $mode, 'stateDir' => null], static fn (string $line): bool => true);
        $handler = new class ($app ?? static fn (): Response => new Response(200, [], 'ok')) implements RequestHandlerInterface {
            public function __construct(private readonly mixed $app)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                return ($this->app)($request);
            }
        };
        $response = (new Protect($wiqa, new Psr17Factory()))->process($request, $handler);
        self::assertNull(Visit::running());
        return $response;
    }

    private static function sql(ServerRequestInterface $request): Response
    {
        return new Response(200, [], Wiqa::sql("select * from t where a = '" . ($request->getQueryParams()['q'] ?? '') . "'"));
    }

    /** @return iterable<string, array{ServerRequestInterface, 1?: callable}> */
    public static function attacks(): iterable
    {
        $get = new ServerRequest('GET', '/');
        $post = new ServerRequest('POST', '/');
        $bad = $get->withQueryParams(['q' => "x' or 1=1 -- "]);
        yield 'sql' => [$bad, self::sql(...)];
        yield 'sql, refusal caught' => [$bad, static function (ServerRequestInterface $request): Response {
            try {
                return self::sql($request);
            } catch (Blocked) {
                return new Response(200, [], 'sorry');
            }
        }];
        yield 'query' => [$get->withQueryParams(['q' => ['$ne' => '1']])];
        yield 'cookie' => [$get->withCookieParams(['a' => ['b' => 'O:8:"Evil\Obj":0:{}']])];
        yield 'parsed object' => [$post->withParsedBody((object) ['q' => (object) ['$ne' => 1]])];
        yield 'text nobody parsed' => [$post->withBody(Stream::create('{"q":{"$ne":1}}'))->withHeader('Content-Type', 'text/plain')];
        yield 'body that can be read once' => [$post->withBody(self::socket('{"q":{"$ne":1}}'))->withHeader('Content-Type', 'application/json')];
        yield 'upload in a tree' => [$post->withUploadedFiles(['f' => ['a' => [new UploadedFile(Stream::create('<?php a();'), 10, UPLOAD_ERR_OK, 'x.php', 'image/png')]]])];
        yield 'redirect' => [$get->withQueryParams(['to' => 'https://evil.example/x']), static fn (): Response => new Response(302, ['Location' => 'https://evil.example/x'])];
    }

    #[DataProvider('attacks')]
    public function testAttacks(ServerRequestInterface $request, ?callable $app = null): void
    {
        $response = $this->send($request, $app);
        self::assertSame(403, $response->getStatusCode());
        self::assertStringContainsString('blocked_by_wiqa', (string) $response->getBody());
        self::assertNotSame(403, $this->send($request, $app, 'monitor')->getStatusCode());
    }

    public function testWhatAWorkerDoesAfterwardsIsItsOwn(): void
    {
        $this->send((new ServerRequest('GET', '/'))->withQueryParams(['host' => '127.0.0.1']));
        self::assertNull(Visit::current());
        self::assertSame('http://127.0.0.1:6379/job', Wiqa::url('http://127.0.0.1:6379/job'));
    }

    public function testTheAppStillReadsWhatWasSent(): void
    {
        $file = new UploadedFile(Stream::create('hello'), 5, UPLOAD_ERR_OK, 'x.txt', 'text/plain');
        $request = (new ServerRequest('POST', '/'))->withUploadedFiles(['f' => $file])->withBody(self::socket('{"q":"mine"}'));
        $response = $this->send($request, static fn (ServerRequestInterface $request): Response => new Response(
            200,
            [],
            $request->getBody()->getContents() . $request->getUploadedFiles()['f']->getStream()->getContents(),
        ));
        self::assertSame('{"q":"mine"}hello', (string) $response->getBody());
    }

    /** A stream that cannot go back, as some servers give. */
    private static function socket(string $text): Stream
    {
        $pair = stream_socket_pair(PHP_OS_FAMILY === 'Windows' ? STREAM_PF_INET : STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);
        fwrite($pair[0], $text);
        fclose($pair[0]);
        $stream = Stream::create($pair[1]);
        self::assertFalse($stream->isSeekable());
        return $stream;
    }
}
