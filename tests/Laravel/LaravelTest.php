<?php

declare(strict_types=1);

namespace Wiqa\Tests\Laravel;

use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Wiqa\Laravel\WiqaServiceProvider;
use Wiqa\Visit;

/** Each attack is run without Wiqa first (monitor stops nothing), so that one that does not work proves nothing here. */
final class LaravelTest extends TestCase
{
    private const LEAK = "zz' union select secret from people -- x";

    protected function getPackageProviders($app): array
    {
        return [WiqaServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $memory = ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => ''];
        $app['config']->set('database.default', 'one');
        $app['config']->set('database.connections', ['one' => $memory, 'two' => $memory]);
    }

    protected function setUp(): void
    {
        parent::setUp();
        foreach (['one', 'two'] as $name) {
            Schema::connection($name)->create('people', function ($table): void {
                $table->string('name');
                $table->string('secret');
            });
            DB::connection($name)->table('people')->insert(['name' => 'mona', 'secret' => 'TOP']);
        }
        $sql = static fn (Request $r): string => "select name from people where name = '{$r->input('q')}'";
        Route::any('/hole', static fn (Request $r) => DB::select($sql($r)));
        Route::any('/two', static fn (Request $r) => DB::connection('two')->select($sql($r)));
        Route::any('/caught', static function (Request $r) use ($sql) {
            try {
                return DB::select($sql($r));
            } catch (\Throwable) {
                return ['ok' => true];
            }
        });
        Route::any('/path/{q}', static fn (string $q) => DB::select("select name from people where name = '$q'"));
        Route::any('/lazy', static fn (Request $r) => iterator_to_array(DB::cursor($sql($r))));
        Route::any('/fine', static fn (Request $r) => DB::table('people')->where('name', $r->input('q'))->orWhere('name', 'mona')->get('name'));
        Route::any('/later', static function (Request $r): array {
            $name = $r->input('q');
            app()->terminating(static fn () => DB::unprepared("update people set name = '$name'"));
            return ['ok' => true];
        });
    }

    /** @return iterable<string, array{\Closure(): Request}> */
    public static function changedOnTheWay(): iterable
    {
        $quote = "' or 1=1 -- ";
        yield 'route parameter with slashes' => [static fn () => Request::create("/rest/'/**/union/**/select/**/secret/**/from/**/people/**/where/**/1/**/or/**/'")];
        yield 'after a request inside' => [static fn () => Request::create('/inside', 'GET', ['q' => self::LEAK])];
        yield 'given to a request inside' => [static fn () => Request::create('/handed', 'GET', ['q' => self::LEAK])];
        yield 'address before the proxy' => [static fn () => Request::create('/proxy', server: ['HTTP_X_FORWARDED_FOR' => self::LEAK])];
        yield 'name of an uploaded file' => [static fn () => Request::create('/file', 'POST', files: ['f' => new UploadedFile(__FILE__, self::LEAK, 'text/plain', null, true)])];
        yield 'items' => [static fn () => Request::create('/items', 'GET', ['q' => "zz,a') union select secret from people where ('1'='1"])];
        yield 'words' => [static fn () => Request::create('/words', 'GET', ['q' => "zz x'/**/union/**/select/**/secret/**/from/**/people--"])];
        yield 'escaped for LIKE' => [static fn () => Request::create('/like', 'GET', ['q' => self::LEAK . '_'])];
        yield 'first of a repeated name' => [static fn () => Request::create('/query?q=' . rawurlencode(self::LEAK) . '&q=ok')];
        yield 'first of a repeated name in a form' => [static fn () => Request::create('/form', 'POST', ['q' => 'ok'],
            server: ['CONTENT_TYPE' => 'application/x-www-form-urlencoded'], content: 'q=' . rawurlencode(self::LEAK) . '&q=ok')];
        yield 'JSON that says it is a form' => [static fn () => Request::create('/raw', 'POST', ['{"q":"zz' => ''], content: json_encode(['q' => self::LEAK]))];
    }

    /** @param \Closure(): Request $request */
    #[DataProvider('changedOnTheWay')]
    public function testAnAttackThatReachesTheStatementInPartsIsStopped(\Closure $request): void
    {
        $sql = static fn (string $q): string => "select name from people where name = '$q'";
        Route::any('/rest/{q}', static fn (string $q) => DB::select($sql($q)))->where('q', '.*');
        Route::any('/ping', static fn () => ['ok' => true]);
        Route::any('/inside', static function (Request $r) use ($sql) {
            app()->handle(Request::create('/ping'));
            return DB::select($sql($r->query('q')));
        });
        Route::any('/handed', static fn (Request $r) => app()->handle(Request::create('/hole', 'GET', ['q' => $r->query('q')])));
        Route::any('/proxy', static fn (Request $r) => DB::select($sql($r->header('X-Forwarded-For'))));
        Route::any('/file', static fn (Request $r) => DB::select($sql($r->file('f')->getClientOriginalName())));
        Route::any('/items', static fn (Request $r) => DB::select("select name from people where name in ('" . implode("','", explode(',', $r->input('q'))) . "')"));
        Route::any('/words', static fn (Request $r) => array_map(static fn (string $word) => DB::select($sql($word)), explode(' ', $r->input('q'))));
        Route::any('/like', static fn (Request $r) => DB::select("select name from people where name like '%" . addcslashes($r->input('q'), '%_') . "'"));
        $first = static fn (string $sent): string => urldecode(substr(explode('&', $sent)[0], 2));
        Route::any('/query', static fn (Request $r) => DB::select($sql($first($r->server('QUERY_STRING')))));
        Route::any('/form', static fn (Request $r) => DB::select($sql($first($r->getContent()))));
        Route::any('/raw', static fn (Request $r) => DB::select($sql(json_decode($r->getContent(), true)['q'])));

        $kernel = $this->app->make(\Illuminate\Contracts\Http\Kernel::class);
        self::assertStringContainsString('TOP', $kernel->handle($request())->getContent());
        Visit::end();
        $this->block();
        self::assertSame(403, $kernel->handle($request())->getStatusCode());
    }

    public function testWhatFollowsARefusedHugeRequestIsNotJudgedByHalfOfIt(): void
    {
        Route::post('/again', static function (Request $r): string {
            $sql = "update people set secret = '{$r->header('X-Note')}'";
            try {
                DB::update($sql);
            } catch (\Throwable) {
                DB::update($sql);
            }
            return 'ok';
        });
        $this->block();
        $padding = array_map(static fn (int $i): string => str_repeat('a;', 50_000) . $i, range(1, 170));
        $answer = $this->post('/again', ['padding' => $padding], ['X-Note' => "x' || 'PWNED"]);
        self::assertSame('oversized-input', $answer->json('kind'));
        Visit::end();
        self::assertSame('TOP', DB::table('people')->value('secret'));
    }

    public function testARequestInsideEndsNothing(): void
    {
        $query = static fn (Request $r) => DB::select("select name from people where name = '{$r->query('q')}'");
        Route::any('/ping', static fn () => ['ok' => true]);
        Route::any('/finished', static function (Request $r) use ($query) {
            $kernel = app(\Illuminate\Contracts\Http\Kernel::class);
            $inner = Request::create('/ping');
            $kernel->terminate($inner, $kernel->handle($inner));
            return $query($r);
        });
        Route::any('/stream', static fn (Request $r) => response()->stream(static function () use ($r, $query): void {
            app()->handle(Request::create('/ping'));
            echo json_encode($query($r));
        }));
        $url = '?q=' . rawurlencode(self::LEAK);
        self::assertStringContainsString('TOP', $this->get("/finished$url")->getContent());
        self::assertStringContainsString('TOP', $this->get("/stream$url")->streamedContent());
        $this->block();
        self::assertSame(403, $this->get("/finished$url")->getStatusCode());
        self::assertNull(Visit::current());
        $answer = $this->get("/stream$url");
        $this->expectException(\Wiqa\Blocked::class);
        $level = ob_get_level();
        try {
            $answer->streamedContent();
        } finally {
            while (ob_get_level() > $level) {
                ob_end_clean();
            }
        }
    }

    public function testALogThatFailsBreaksNothing(): void
    {
        Log::shouldReceive('warning')->andThrow(new \UnexpectedValueException('the disk is full'));
        $before = ini_set('error_log', PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null');
        $this->get('/hole?q=' . rawurlencode(self::LEAK))->assertOk();
        $this->block();
        $this->get('/hole?q=' . rawurlencode(self::LEAK))->assertForbidden();
        ini_set('error_log', (string) $before);
    }

    public function testAnUploadStaysWholeForTheApp(): void
    {
        Route::put('/upload', static function (Request $r): string {
            DB::table('people')->count();
            return md5($r->getContent());
        });
        $this->block();
        foreach ([random_bytes(3_000_000), str_repeat('<p class="a">Café &amp; crème 50% \\ it\'s</p>', 15_000)] as $body) {
            $answer = $this->call('PUT', '/upload', server: ['CONTENT_TYPE' => 'application/octet-stream'], content: $body);
            self::assertSame(md5($body), $answer->getContent());
        }
    }

    /** @return iterable<string, array{string}> */
    public static function holes(): iterable
    {
        foreach (['/hole', '/two', '/caught', '/lazy'] as $path) {
            yield $path => [$path . '?q=' . rawurlencode(self::LEAK)];
        }
        yield '/path' => ['/path/' . rawurlencode(self::LEAK)];
    }

    #[DataProvider('holes')]
    public function testAnAttackThatWorksIsStopped(string $url): void
    {
        self::assertStringContainsString('TOP', $this->get($url)->getContent());
        $this->block();
        Log::shouldReceive('warning')->andReturnNull();
        $answer = $this->get($url);
        self::assertSame(403, $answer->getStatusCode());
        self::assertSame(['detail', 'error', 'kind', 'reference'], array_keys($answer->json()));
        self::assertSame('sql-injection', $answer->json('kind'));
    }

    public function testBodiesOfEveryTypeAreRead(): void
    {
        $this->block();
        self::assertSame(403, $this->post('/hole', ['q' => self::LEAK])->getStatusCode());
        self::assertSame(403, $this->postJson('/hole', ['q' => self::LEAK])->getStatusCode());
        self::assertSame(200, $this->postJson('/hole', ['q' => 'mona'])->getStatusCode());
    }

    public function testWhatRunsAfterTheAnswerIsJudgedToo(): void
    {
        $url = '/later?q=' . rawurlencode("x', secret = 'gone");
        $this->block();
        try {
            $this->get($url);
            self::fail('not stopped');
        } catch (\Wiqa\Blocked) {
            Visit::end();
            self::assertSame('TOP', DB::table('people')->value('secret'));
        }
        $this->app['config']->set('wiqa.mode', 'monitor');
        $this->app->forgetInstance(\Wiqa\Wiqa::class);
        $this->app->make(\Illuminate\Contracts\Http\Kernel::class);
        $this->get($url);
        self::assertSame('gone', DB::table('people')->value('secret'));
    }

    public function testAWorkerThatKeepsOneAppKeepsNothingOfItsRequests(): void
    {
        $callbacks = fn (): int => count((fn (): array => $this->terminatingCallbacks)->call($this->app));
        $this->get('/echo');
        $before = $callbacks();
        for ($i = 0; $i < 5; $i++) {
            $this->get('/echo');
        }
        self::assertSame($before, $callbacks());
    }

    public function testTheAppsOwnQueriesAfterARequestAreItsOwn(): void
    {
        $this->block();
        $this->get('/fine?q=' . rawurlencode('1 or 1=1'))->assertOk();
        self::assertNull(Visit::current());
        self::assertCount(1, DB::select('select * from people where rowid = 1 or 1=1'));
    }

    public function testAWeakKeyOfTokensIsLogged(): void
    {
        $lines = [];
        $this->app['log']->listen(static function (object $one) use (&$lines): void {
            $lines[] = $one->message;
        });
        $folder = sys_get_temp_dir() . '/wiqa-laravel-' . bin2hex(random_bytes(6)); // what is said once a day is said anew
        $this->app['config']->set('wiqa.stateDir', $folder);
        $this->app->forgetInstance(\Wiqa\Wiqa::class);
        $this->app['config']->set('jwt', ['secret' => str_repeat('k9', 32), 'algo' => 'HS256']);
        $this->get('/fine');
        $this->app['config']->set('jwt', ['secret' => 'short', 'algo' => 'RS256']);
        $this->get('/fine');
        self::assertStringNotContainsString('jwt-misuse', implode($lines));
        $this->app['config']->set('jwt', ['secret' => 'changeme-9']);
        $this->get('/fine')->assertOk();
        self::assertStringContainsString('jwt-misuse', implode($lines));
        self::assertStringNotContainsString('changeme-9', implode($lines));
        array_map(unlink(...), glob("$folder/*") ?: []);
        @rmdir($folder);
    }

    public function testOrdinaryTextPasses(): void
    {
        $this->block();
        foreach (['(*)', 'count(*)', 'limit 1', '= ?', "O'Brien", "'", '"', 'is null', "' or '1'='1", 'قهوة بـ"نعناع"; -- شكرا', '*', ''] as $text) {
            $this->get('/fine?q=' . rawurlencode($text))->assertOk()->assertExactJson([['name' => 'mona']]);
        }
    }

    private function block(): void
    {
        $this->app['config']->set('wiqa.mode', 'block');
        $this->app->forgetInstance(\Wiqa\Wiqa::class);
    }
}
