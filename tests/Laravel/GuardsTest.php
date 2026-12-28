<?php

declare(strict_types=1);

namespace Wiqa\Tests\Laravel;

use Illuminate\Auth\Events\Failed;
use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Orchestra\Testbench\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Wiqa\Guard\OwnerGuard;
use Wiqa\Laravel\WiqaServiceProvider;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** The guards besides plain SQL at Laravel's own calls. Each attack is run in monitor mode first: one that does not work proves nothing. */
final class GuardsTest extends TestCase
{
    private string $folder;
    /** @var list<string> */
    private array $found = [];

    protected function getPackageProviders($app): array
    {
        return [WiqaServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $this->folder = sys_get_temp_dir() . '/wiqa-laravel-' . bin2hex(random_bytes(5));
        $app['config']->set('wiqa.stateDir', "$this->folder/state"); // runs at the same time do not count each other's logins
        $app['config']->set('database.default', 'one');
        $app['config']->set('database.connections.one', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => 'x_']);
        $app['config']->set('app.debug', true);
        $app['config']->set('wiqa.onFinding', function (object $finding): void {
            $this->found[] = $finding->kind;
        });
    }

    protected function setUp(): void
    {
        parent::setUp();
        OwnerGuard::forget();
        File::makeDirectory("$this->folder/files", 0755, true);
        file_put_contents("$this->folder/secret.txt", 'TOP');
        file_put_contents("$this->folder/files/a.txt", 'fine');
        Schema::create('orders', function ($table): void {
            $table->id();
            $table->string('note');
            $table->string('role')->nullable();
            $table->integer('user_id');
        });
        DB::table('orders')->insert([
            ['id' => 1, 'note' => 'mine', 'user_id' => 7], ['id' => 2, 'note' => 'TOP', 'user_id' => 8],
            ['id' => 3, 'note' => "zz' union select 'TOP' -- ", 'user_id' => 7],
        ]);
        $files = "$this->folder/files";
        Route::any('/raw', static fn (Request $r) => DB::getPdo()->query("select note from x_orders where note = '{$r->input('q')}'")->fetchAll(\PDO::FETCH_COLUMN));
        Route::any('/stored', static function (): array {
            $note = DB::table('orders')->where('id', 3)->value('note');
            return DB::select("select note from x_orders where note = '$note'");
        });
        Route::any('/run', static fn (Request $r) => Process::run("echo {$r->input('q')}")->output());
        Route::any('/args', static fn (Request $r) => str_contains(Process::run([PHP_BINARY, '-n', $r->input('q')])->output(), '[PHP Modules]') ? 'TOP' : '');
        Route::any('/read', static fn (Request $r) => File::get("$files/{$r->input('q')}"));
        Route::any('/send', static fn (Request $r) => response()->file("$files/{$r->input('q')}"));
        Route::any('/blade', static fn (Request $r) => Blade::render("Hello {$r->input('q')} {{ \$name }}", ['name' => 'x']));
        Route::any('/go', static fn (Request $r) => redirect($r->input('q')));
        Route::any('/return', static fn (Request $r) => redirect($r->header('Referer')));
        Route::any('/order/{id}', static fn (string $id) => DB::table('orders')->where('id', $id)->value('note'));
        Route::any('/save', static fn (Request $r) => DB::table('orders')->where('id', 1)->update($r->all()) . DB::table('orders')->where('id', 1)->value('role'));
        Route::any('/fail', static fn () => throw new \RuntimeException('TOP'));
        Route::any('/echo', static fn (Request $r) => 'TOP');
    }

    protected function tearDown(): void
    {
        File::deleteDirectory($this->folder);
        OwnerGuard::forget();
        parent::tearDown();
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function attacks(): iterable
    {
        yield 'getPdo()->query()' => ['/raw', "zz' union select 'TOP' -- ", 'sql-injection'];
        yield 'saved earlier' => ['/stored', '', 'second-order-injection'];
        yield 'command' => ['/run', 'x & echo TOP', 'command-injection'];
        yield 'argument' => ['/args', '-m', 'command-injection'];
        yield 'file' => ['/read', '../secret.txt', 'path-traversal'];
        yield 'file that is sent' => ['/send', '../secret.txt', 'path-traversal'];
        yield 'template' => ['/blade', '{{ strtoupper("top") }}', 'template-injection'];
        yield 'operator' => ['/echo?q[$ne]=', '', 'nosql-operator'];
    }

    #[DataProvider('attacks')]
    public function testAnAttackThatWorksIsStopped(string $path, string $sent, string $kind): void
    {
        $url = $sent === '' ? $path : "$path?q=" . rawurlencode($sent);
        $answer = $this->get($url);
        self::assertStringContainsString('TOP', $answer->baseResponse instanceof \Symfony\Component\HttpFoundation\BinaryFileResponse
            ? $answer->getFile()->getContent() : $answer->getContent());
        self::assertSame([$kind], $this->found);
        $this->with(['mode' => 'block']);
        $answer = $this->get($url);
        self::assertSame([403, $kind], [$answer->getStatusCode(), $answer->json('kind')]);
    }

    public function testOrdinaryUseOfTheSameCalls(): void
    {
        $this->with(['mode' => 'block']);
        $this->get('/raw?q=mine')->assertOk()->assertSee('mine');
        $this->get('/run?q=hello')->assertOk()->assertSee('hello');
        $this->get('/read?q=a.txt')->assertOk()->assertSee('fine');
        $this->get('/send?q=a.txt')->assertOk();
        $this->get('/blade?q=Mona')->assertOk()->assertSee('Hello Mona x');
        $this->get('/go?q=' . rawurlencode('/home'))->assertRedirect('/home');
        self::assertSame([], $this->found);
    }

    public function testAnUploadedPageIsRefused(): void
    {
        $this->with(['mode' => 'block']);
        $file = static fn (string $name, string $content) => UploadedFile::fake()->createWithContent($name, $content);
        self::assertSame('malicious-upload', $this->post('/echo', ['f' => [['a' => $file('x.png', '<?php system($_GET[0]);')]]])->json('kind'));
        $this->post('/echo', ['f' => $file('x.txt', 'hello')])->assertOk();
    }

    public function testARedirectToASiteTheVisitorChose(): void
    {
        $url = '/go?q=' . rawurlencode('https://evil.example/x');
        $this->get($url)->assertRedirect('https://evil.example/x');
        $this->with(['mode' => 'block']);
        self::assertSame('open-redirect', $this->get($url)->json('kind'));
        // the page the visitor came from is no trap by itself, and hides none
        $there = ['Referer' => 'https://evil.example/x'];
        self::assertSame('open-redirect', $this->get($url, $there)->json('kind'));
        $this->get('/return', $there)->assertRedirect('https://evil.example/x');
    }

    public function testAnErrorPage(): void
    {
        $this->get('/fail', ['Accept' => 'application/json'])->assertSee('TOP');
        $this->with(['mode' => 'block']);
        $answer = $this->get('/fail', ['Accept' => 'application/json']);
        self::assertSame([500, 'server_error'], [$answer->getStatusCode(), $answer->json('error')]);
    }

    public function testRecordsOfOthers(): void
    {
        Route::any('/as/{user}/order/{id}', static function (string $user, string $id): mixed {
            Wiqa::setUser((int) $user);
            return DB::table('orders')->where('id', $id)->value('note');
        });
        Wiqa::ownedBy(Order::class);
        $this->get('/as/7/order/2')->assertSee('TOP');
        self::assertSame(['idor'], $this->found);
        $this->with(['mode' => 'block']);
        self::assertSame('idor', $this->get('/as/7/order/2')->json('kind'));
        self::assertSame('idor', $this->get('/as/7/order/' . rawurlencode(' 02'))->json('kind'));
        $this->get('/as/7/order/1')->assertSee('mine');
        $this->get('/as/8/order/2')->assertSee('TOP');
        $this->get('/order/2')->assertSee('TOP'); // nobody said who asks

        Wiqa::ownedBy(Order::class, sharedIf: static fn (array $order): bool => $order['note'] === 'TOP');
        $this->get('/as/7/order/2')->assertSee('TOP');
        Wiqa::ownedBy(Order::class, 'no_such_column');
        $this->get('/as/7/order/2')->assertSee('TOP');
    }

    public function testAFieldTheFormNeverHad(): void
    {
        $this->post('/save', ['role' => 'admin'])->assertSee('admin');
        self::assertSame(['mass-assignment'], $this->found);
        $this->with(['mode' => 'block']);
        $this->post('/save', ['role' => 'admin'])->assertSee('admin');
        $this->with(['mode' => 'block', 'massAssignment' => 'block']);
        self::assertSame('mass-assignment', $this->post('/save', ['role' => 'root'])->json('kind'));
        self::assertSame('admin', DB::table('orders')->where('id', 1)->value('role'));
    }

    public function testAnAddressInsideTheNetwork(): void
    {
        $asked = [];
        Http::fake(static function ($request) use (&$asked) {
            $asked[] = $request->url();
            return Http::response('TOP');
        });
        Route::any('/fetch', static fn (Request $r) => Http::get($r->input('q'))->body());
        Route::any('/own', static fn (Request $r) => Http::get('http://127.0.0.1:9000/x')->body());
        $this->get('/fetch?q=' . rawurlencode('http://127.0.0.1:9000/x'))->assertSee('TOP');
        $this->with(['mode' => 'block']);
        foreach (['http://127.0.0.1:9000/x', 'http://2130706433/', 'http://169.254.169.254/latest', 'http://localhost/'] as $url) {
            self::assertSame('ssrf', $this->get('/fetch?q=' . rawurlencode($url))->json('kind'), $url);
        }
        $this->get('/own?q=' . rawurlencode('it fails at http://127.0.0.1:3000/x'))->assertSee('TOP');
        $this->get('/own')->assertSee('TOP');
        self::assertCount(3, $asked);
    }

    public function testALoginThatFailsByRedirectIsCounted(): void
    {
        Route::any('/login', static function (): mixed {
            event(new Failed('web', null, []));
            return redirect('/login');
        });
        $this->with(['mode' => 'block', 'loginLimit' => 2]);
        $try = fn () => $this->post('/login', ['email' => 'a@x.example', 'password' => 'x']);
        $try()->assertRedirect();
        $try()->assertRedirect();
        $try()->assertStatus(429);
    }

    public function testAPathThatIsExcepted(): void
    {
        $this->with(['mode' => 'block', 'paths' => ['/raw' => 'monitor', '/run' => ['sql-injection']]]);
        $attack = rawurlencode("zz' union select 'TOP' -- ");
        $this->get("/raw?q=$attack")->assertOk()->assertSee('TOP');
        self::assertSame(['sql-injection'], $this->found);
        foreach (['/%72aw', '//raw', '/raw//'] as $path) {
            $answer = $this->app->make(\Illuminate\Contracts\Http\Kernel::class)->handle(Request::create("http://localhost$path?q=$attack"));
            self::assertContains($answer->getStatusCode(), [403, 404], $path); // not found in some versions
        }
        self::assertSame('command-injection', $this->get('/run?q=' . rawurlencode('x & echo TOP'))->json('kind'));
    }

    public function testWhatTheAppBoundIsLeftAlone(): void
    {
        self::assertInstanceOf(\PDO::class, DB::getPdo());
        self::assertSame(\Wiqa\Laravel\GuardedFiles::class, $this->app['files']::class);
        $connector = new \Illuminate\Database\Connectors\SQLiteConnector();
        $app = new \Illuminate\Foundation\Application();
        $app->bind('db.connector.sqlite', static fn () => $connector);
        $own = new class () extends \Illuminate\Filesystem\Filesystem {
        };
        $app->instance('files', $own);
        \Wiqa\Laravel\Hooks::register($app);
        self::assertSame([$connector, $own], [$app->make('db.connector.sqlite'), $app->make('files')]);
    }

    /** @param array<string, mixed> $options */
    private function with(array $options): void
    {
        foreach ($options as $name => $value) {
            $this->app['config']->set("wiqa.$name", $value);
        }
        $this->app->forgetInstance(Wiqa::class);
        $this->found = [];
        Visit::end();
    }
}

final class Order extends \Illuminate\Database\Eloquent\Model
{
}
