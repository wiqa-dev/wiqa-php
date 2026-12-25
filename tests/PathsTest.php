<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Answer;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Guard\CommandGuard;
use Wiqa\Guard\DatabaseGuard;
use Wiqa\Paths;
use Wiqa\Reply\Reply;
use Wiqa\SentFile;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** ['paths' => ...]: one path is only watched, or spared one check, and every other path is still refused. */
final class PathsTest extends TestCase
{
    private const XSS = '<img src=x onerror=alert(1)>';
    private const SQL = "x' OR '1'='1";
    private const PATHS = ['/hooks/git' => 'monitor', '/posts/*' => ['xss'], '/منتجات/*' => ['xss']];
    private string $dir;
    /** @var list<string> */
    private array $log = [];

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/wiqa-test-' . bin2hex(random_bytes(6));
    }

    protected function tearDown(): void
    {
        Visit::end();
        array_map(unlink(...), glob("$this->dir/*") ?: []);
        @rmdir($this->dir);
    }

    /** @return iterable<string, array{string, bool}> */
    public static function spellings(): iterable
    {
        foreach (['/hooks/git', '/hooks/git/', '/posts/7', '/posts/7/', '/posts/' . rawurlencode('قهوة'), '/' . rawurlencode('منتجات') . '/7', '/منتجات/7', "/posts/it's"] as $path) {
            yield $path => [$path, true];
        }
        foreach (['/Hooks/git', '//hooks/git', '/hooks//git', '/hooks/git//', '/hooks/%67it', '/hooks%2fgit', '/hooks%2Fgit', '/hooks', '/hooks/git/x', '/x/../hooks/git', '/hooks/./git', '/hooks/git;a',
            '/posts', '/posts/', '/posts//', '/posts/7/x', '/posts/%2e%2e', '/posts/..', '/posts/.', '/posts/a%2fb', '/posts/a%5cb', '/posts/a\\b', '/posts/a;b', '/posts/%252e', '/posts/%23', '/posts/%3f', '/posts/%00',
            "/posts/a%0A", '/posts/%ff', '/posts/%zz', '/POSTS/7', '/', ''] as $path) {
            yield "not $path" => [$path, false];
        }
    }

    #[DataProvider('spellings')]
    public function testOnlyTheDeclaredPathIsSpared(string $path, bool $spared): void
    {
        self::assertSame($spared ? '' : 'xss', $this->send($path, self::XSS));
        self::assertCount(1, preg_grep('/ xss /', $this->log), 'logged all the same');
    }

    public function testAWatchedPathRefusesNothingAndOneCheckSparesNoOther(): void
    {
        self::assertSame('', $this->send('/hooks/git', self::SQL));
        self::assertStringStartsWith('wiqa monitor sql-injection /hooks/git', $this->log[0]);
        self::assertSame('sql-injection', $this->send('/posts/7', self::SQL));
        self::assertSame('sql-injection', $this->send('/other', self::SQL));
    }

    public function testAttacksOnSparedPathsBanNobody(): void
    {
        $options = ['banAfter' => 2];
        for ($i = 0; $i < 5; $i++) {
            self::assertSame(['', ''], [$this->send('/hooks/git', self::SQL, $options), $this->send('/posts/7', self::XSS, $options)]);
        }
        self::assertSame('', $this->send('/a', 'mona', $options));
        self::assertSame('sql-injection', $this->send('/a', self::SQL, $options));
        self::assertSame('sql-injection', $this->send('/a', self::SQL, $options));
        self::assertSame('banned_by_wiqa', $this->send('/a', 'mona', $options));
        self::assertSame('banned_by_wiqa', $this->send('/posts/7', 'mona', $options));
        self::assertSame('', $this->send('/hooks/git', 'mona', $options), 'a path that is only watched refuses nobody');
    }

    public function testWhatASparedCheckFindsHidesNothing(): void
    {
        $stored = "x' or '9'='9";
        $app = static function () use ($stored): void {
            DatabaseGuard::readBack([['v' => $stored]]);
            DatabaseGuard::statement("select v from t where v = '$stored' or v = '" . self::SQL . "'", 'sqlite');
        };
        self::assertSame('second-order-injection', $this->send('/a', self::SQL, ['paths' => ['/a' => ['sql-injection']]], $app));
        self::assertSame('', $this->send('/a', self::SQL, ['paths' => ['/a' => ['sql-injection', 'second-order-injection']]], $app));
        $run = static function (): void {
            DatabaseGuard::readBack([['v' => 'a & id']]);
            CommandGuard::check('echo ' . 'b & id a & id');
        };
        self::assertSame('second-order-injection', $this->send('/a', 'b & id', ['paths' => ['/a' => ['command-injection']]], $run));
    }

    public function testAnOversizedRequestThatIsSparedIsStillJudged(): void
    {
        $options = ['paths' => ['/up' => ['oversized-input']]];
        $deep = array_reduce(range(1, 300), static fn (mixed $inner): array => [$inner], 'x');
        $send = fn (string $path, array $files = [], string $q = ''): string => $this->visit(new Facts('POST', $path, ['q' => $q], $deep, files: $files), $options, null);
        self::assertSame('oversized-input', $send('/other'));
        self::assertSame('', $send('/up'));
        self::assertSame('malicious-upload', $send('/up', [new SentFile('f', 'a.php', 'image/png', __FILE__)]));
        self::assertSame('sql-injection', $this->visit(new Facts('POST', '/up', ['q' => self::SQL], $deep), $options, self::search(self::SQL)));
    }

    public function testChecksOutsideTheScan(): void
    {
        $forged = fn (string $path): string => $this->visit(new Facts('POST', $path, cookies: ['s' => '1'], headers: ['host' => 'shop.example', 'origin' => 'https://evil.example']),
            ['crossSite' => 'block', 'paths' => ['/a' => ['cross-site-request']]], null);
        self::assertSame(['', 'cross-site-request'], [$forged('/a'), $forged('/b')]);
        $leak = new Reply(500, [], static fn (): string => '#0 /app/x.php(12): f()');
        $broken = fn (string $path): string => $this->visit(new Facts(path: $path), ['paths' => ['/a' => ['error-leak']]], null, $leak);
        self::assertSame(['', 'server_error'], [$broken('/a'), $broken('/b')]);
        $login = fn (string $path): string => $this->visit(new Facts('POST', $path, body: ['email' => 'a@x', 'password' => 'x'], peer: '203.0.113.9'),
            ['loginLimit' => 1, 'paths' => ['/a' => ['brute-force']]], null, new Reply(401));
        self::assertSame(['', '', '', 'login_locked_by_wiqa'], [$login('/a'), $login('/a'), $login('/b'), $login('/b')]);
    }

    /** @return iterable<string, array{array<mixed>}> */
    public static function mistakes(): iterable
    {
        foreach ([['hooks/git' => 'monitor'], ['/a' => 'off'], ['/a' => []], ['/a' => ['sqli']], ['/a' => true], ['/a' => ['xss', 'misconfig']], ['/a']] as $paths) {
            yield json_encode($paths) => [$paths];
        }
    }

    /** @param array<mixed> $paths */
    #[DataProvider('mistakes')]
    public function testAMistakeInTheSettingIsSaidAtStart(array $paths): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('paths');
        new Wiqa(['paths' => $paths]);
    }

    public function testRulesThatMeetAddUp(): void
    {
        $paths = new Paths(['/a/*' => ['xss'], '/a/b' => ['idor'], '/a/c' => 'monitor']);
        self::assertSame([['xss', 'idor'], null, ['xss'], []], array_map($paths->spared(...), ['/a/b', '/a/c', '/a/d', '/b']));
    }

    private static function search(string $name): \Closure
    {
        return static fn () => DatabaseGuard::statement("select name from users where name = '$name'", 'sqlite');
    }

    /** @param array<string, mixed> $options */
    private function send(string $path, string $q, array $options = [], ?\Closure $app = null): string
    {
        return $this->visit(new Facts(path: $path, query: ['q' => $q], peer: '203.0.113.9'), $options, $app ?? self::search($q));
    }

    /**
     * The kind of what Wiqa answers in the app's place, or ''.
     *
     * @param array<string, mixed> $options
     */
    private function visit(Facts $facts, array $options, ?\Closure $app, ?Reply $reply = null): string
    {
        $wiqa = new Wiqa($options + ['mode' => 'block', 'stateDir' => $this->dir, 'paths' => self::PATHS], function (string $line): void {
            $this->log[] = $line;
        });
        $visit = $wiqa->begin(static fn (): Facts => $facts);
        try {
            $visit->answer ?? ($app === null ? null : $app());
        } catch (Blocked) {
            // finish() answers
        }
        $answer = $wiqa->finish($visit, $reply ?? new Reply(200));
        $visit->leave();
        $body = $answer instanceof Answer ? json_decode($answer->body, true) : [];
        return $body['kind'] ?? $body['error'] ?? '';
    }
}
