<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Answer;
use Wiqa\Door\Door;
use Wiqa\Door\Login;
use Wiqa\Facts;
use Wiqa\Reply\Reply;
use Wiqa\SentFile;
use Wiqa\State\Store;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** What is judged by the request alone and by the answer alone, without any framework. */
final class DoorTest extends TestCase
{
    private const FORM = ['host' => 'shop.example', 'cookie' => 's=1'];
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

    /**
     * One request from begin to end.
     *
     * @param array<string, mixed> $options
     */
    private function send(Facts $facts, array $options = [], ?Reply $reply = null, ?callable $app = null): ?Answer
    {
        $wiqa = new Wiqa($options + ['mode' => 'block', 'stateDir' => $this->dir], function (string $line): void {
            $this->log[] = explode(' | ', $line)[0];
        });
        $visit = $wiqa->begin(static fn (): Facts => $facts);
        if ($visit->answer !== null) {
            $visit->leave();
            return $visit->answer;
        }
        $app !== null && $app($visit);
        $answer = $wiqa->finish($visit, $reply ?? new Reply(200));
        $visit->leave();
        return $answer;
    }

    private static function kind(?Answer $answer): string
    {
        $body = $answer === null ? [] : json_decode($answer->body, true);
        return $body['kind'] ?? $body['error'] ?? '';
    }

    /** @return iterable<string, array{Facts, string}> */
    public static function attacks(): iterable
    {
        yield 'operator' => [new Facts(body: ['password' => ['$ne' => '']]), 'nosql-operator'];
        yield 'operator in JSON nobody parsed' => [new Facts(text: '{"password": {"$ne": ""}}'), 'nosql-operator'];
        yield 'markup' => [new Facts(query: ['q' => '<script>x()</script>']), 'xss'];
        yield 'pattern' => [new Facts(query: ['q' => '(a+)+$']), 'regex-dos'];
        yield 'object' => [new Facts(body: ['d' => 'O:8:"Evil\Obj":0:{}']), 'unsafe-deserialization'];
        yield 'object in a list' => [new Facts(body: ['d' => 'a:1:{i:0;O:8:"Evil\Obj":0:{}}']), 'unsafe-deserialization'];
        yield 'object in a cookie in base64' => [new Facts(cookies: ['d' => base64_encode('O:8:"Evil\Obj":0:{}')]), 'unsafe-deserialization'];
        yield 'object as the body' => [new Facts(text: 'O:8:"Evil\Obj":0:{}'), 'unsafe-deserialization'];
        yield 'xml' => [new Facts(text: '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'), 'xml-external-entity'];
        $entity = '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>';
        yield 'a file of xml' => [new Facts(files: [self::xml($entity)]), 'xml-external-entity'];
        yield 'a file of xml in UTF-16' => [new Facts(files: [self::xml("\xFF\xFE" . mb_convert_encoding($entity, 'UTF-16LE'))]), 'xml-external-entity'];
        yield 'a file of xml behind what looks like its end' => [new Facts(files: [self::xml('<?xml version="1.0"?><!-- <a> --><!DOCTYPE a [<!-- ]> <a> \' --><!ENTITY y "]>">' . "\n" . '<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>')]), 'xml-external-entity'];
        yield 'a file of xml, on the edge of a piece' => [new Facts(files: [self::xml('<!--' . str_repeat(' ', 1_048_576 - 26) . '-->' . $entity)]), 'xml-external-entity'];
        yield 'a file of xml with a long declaration' => [new Facts(files: [self::xml('<!DOCTYPE a [<!ENTITY' . str_repeat(' ', 6_000_000) . 'x SYSTEM "file:///etc/passwd">]>')]), 'xml-external-entity'];
        yield 'xml in UTF-16' => [new Facts(text: mb_convert_encoding('<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]>', 'UTF-16LE')), 'xml-external-entity'];
        yield 'file' => [new Facts(files: [new SentFile('f', 'me.php', 'image/png', __DIR__ . '/Fixtures/Native/Shop.php')]), 'malicious-upload'];
        yield 'markup in the name of a file' => [new Facts(files: [new SentFile('f', '<img src=x onerror=x()>.txt', 'text/plain', null)]), 'xss'];
        yield 'too deep' => [new Facts(text: str_repeat('[', 300) . str_repeat(']', 300)), 'oversized-input'];
    }

    private static function xml(string $text): SentFile
    {
        return new SentFile('f', 'invoice.bin', 'application/octet-stream', null, static function () use ($text): mixed {
            $stream = fopen('php://memory', 'w+b');
            fwrite($stream, $text);
            rewind($stream);
            return $stream;
        });
    }

    public function testOrdinaryFilesOfXmlPass(): void
    {
        $drawing = '<?xml version="1.0"?><!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd" ['
            . '<!ENTITY ns_svg "http://www.w3.org/2000/svg">]><svg xmlns="&ns_svg;"/>';
        $entity = '<!ENTITY x SYSTEM "file:///etc/passwd">';
        foreach ([$drawing, "<?xml version='1.0'?><doc><![CDATA[<!DOCTYPE a [$entity]>]]></doc>", '<!--', '<!-->', '<', '<?', '<?x', '<!DOCTYPE', '<!DOCTYPE a [<!--' . str_repeat(' ', 1_100_000) . "-->]><a><![CDATA[$entity]]></a>",
            "<!DOCTYPE plist PUBLIC '-//Apple//DTD PLIST 1.0//EN' 'http://www.apple.com/DTDs/PropertyList-1.0.dtd'><plist>$entity</plist>", '<a>' . str_repeat('<b>قهوة</b>', 600_000) . '</a>', 'how to write <!ENTITY x SYSTEM "y">', ''] as $text) {
            self::assertNull($this->send(new Facts(files: [self::xml($text)])));
        }
        self::assertSame([], $this->log);
    }

    #[DataProvider('attacks')]
    public function testAttacksInTheRequest(Facts $facts, string $kind): void
    {
        self::assertSame($kind, self::kind($this->send($facts)));
        self::assertNull($this->send($facts, ['mode' => 'monitor']));
        self::assertCount(2, $this->log);
    }

    public function testOrdinaryRequestsPass(): void
    {
        $facts = new Facts(
            method: 'POST',
            path: '/orders/5',
            query: ['$top' => '10', 'q' => 'a < b, O: 5'],
            body: ['schema' => ['$ref' => '#/x'], 'price' => '$5', 'note' => 'a:1:{i:0;s:3:"O:8";}', 'token' => base64_encode('Order number 5')],
            cookies: ['s' => 'eyJpdiI6IjEyMyJ9'],
            headers: self::FORM + ['origin' => 'https://www.shop.example'],
            files: [new SentFile('f', 'تقرير.txt', 'text/plain', null, static fn () => fopen('data://text/plain,hello', 'rb'))],
            text: '<?xml version="1.0" encoding="UTF-8"?><a>1</a>',
        );
        self::assertNull($this->send($facts));
        self::assertSame([], $this->log);
    }

    public function testHtmlFields(): void
    {
        $facts = new Facts(path: '/posts/7/', body: ['blocks' => [['html' => '<script>x()</script>']]]);
        self::assertNull($this->send($facts, ['htmlFields' => ['/posts/*' => ['blocks.html']]]));
        self::assertSame('xss', self::kind($this->send($facts, ['htmlFields' => ['/posts/*' => ['title'], '/posts' => ['blocks.html']]])));
    }

    public function testRequestsFromOtherSites(): void
    {
        $forged = new Facts('POST', cookies: ['s' => '1'], headers: self::FORM + ['origin' => 'https://evil.example.net', 'sec-fetch-site' => 'cross-site']);
        self::assertSame('cross-site-request', self::kind($this->send($forged, ['crossSite' => 'block'])));
        self::assertNull($this->send($forged));
        self::assertNull($this->send($forged, ['crossSite' => 'block', 'trustedOrigins' => ['https://evil.example.net']]));
        self::assertNull($this->send(new Facts('GET', cookies: ['s' => '1'], headers: $forged->headers), ['crossSite' => 'block']));
        self::assertNull($this->send(new Facts('POST', headers: ['origin' => 'https://evil.example.net', 'host' => 'shop.example']), ['crossSite' => 'block']));
        self::assertCount(2, $this->log);
    }

    public function testAnAddressIsBannedAfterItsAttacks(): void
    {
        $attack = new Facts(query: ['q' => '<script>x()</script>'], peer: '203.0.113.9');
        $options = ['banAfter' => 2, 'bansFile' => "$this->dir/bans", 'eventsFile' => "$this->dir/events"];
        mkdir($this->dir);
        self::assertSame('xss', self::kind($this->send($attack, $options)));
        self::assertNull($this->send(new Facts(peer: '203.0.113.9'), $options));
        self::assertSame('xss', self::kind($this->send($attack, $options)));
        $answer = $this->send(new Facts(peer: '203.0.113.9'), $options);
        self::assertSame('banned_by_wiqa', self::kind($answer));
        self::assertGreaterThan(890, (int) $answer->headers['Retry-After']);
        self::assertNull($this->send(new Facts(peer: '203.0.113.99'), $options));
        self::assertMatchesRegularExpression('/^\d+ 203\.0\.113\.9\n$/D', file_get_contents("$this->dir/bans"));
        $events = array_map(json_decode(...), file("$this->dir/events"));
        self::assertSame(['blocked', 'blocked', 'banned'], array_column($events, 'action'));
        self::assertStringNotContainsString('203.0.113.9', implode('', array_map(file_get_contents(...), glob("$this->dir/??"))), 'no address is kept');
    }

    public function testTheFileOfAnotherAppBansToo(): void
    {
        mkdir($this->dir);
        $options = ['banAfter' => 2, 'bansFile' => "$this->dir/bans"];
        file_put_contents("$this->dir/bans", time() - 5 . " 203.0.113.7\n" . time() + 60 . " 203.0.113.8\n");
        self::assertNull($this->send(new Facts(peer: '203.0.113.7'), $options));
        self::assertSame('banned_by_wiqa', self::kind($this->send(new Facts(peer: '203.0.113.8'), $options)));
    }

    public function testThisMachineIsNeverBannedAndTheProxyIsNamed(): void
    {
        $attack = new Facts(query: ['q' => '<script>x()</script>'], headers: ['x-forwarded-for' => '203.0.113.9'], peer: '127.0.0.1', socket: '127.0.0.1');
        for ($i = 0; $i < 3; $i++) {
            self::assertSame('xss', self::kind($this->send($attack, ['banAfter' => 1])));
        }
        self::assertCount(1, preg_grep('/through a proxy/', $this->log));
    }

    public function testTheHeaderOfAProxyIsReadFromItsEnd(): void
    {
        $facts = new Facts(headers: ['x-forwarded-for' => '1.1.1.1, 203.0.113.9, 10.0.0.2'], peer: '10.0.0.3');
        $of = fn (int $proxies): ?string => (new Wiqa(['clientIpHeader' => 'X-Forwarded-For', 'trustedProxies' => $proxies]))->addressOf($facts);
        self::assertSame(['10.0.0.2', '203.0.113.9'], [$of(1), $of(2)]);
    }

    public function testGuessingPasswords(): void
    {
        $options = ['loginLimit' => 2];
        $try = fn (string $who, int $status, string $ip = '203.0.113.9'): string => self::kind($this->send(
            new Facts('POST', '/login', body: ['email' => $who, 'password' => 'x'], peer: $ip), $options, new Reply($status)));
        self::assertSame(['', '', ''], [$try('a@x', 401), $try('a@x', 200), $try('a@x', 401)]);
        self::assertSame(['', 'login_locked_by_wiqa'], [$try('A@x ', 401), $try('a@x', 200)]);
        self::assertSame(['', ''], [$try('b@x', 200), $try('a@x', 200, '203.0.113.10')]);
        foreach (range(1, 5) as $i) { // one guess at each of many
            $try("c$i@x", 401);
        }
        self::assertSame('login_locked_by_wiqa', $try('d@x', 200));
        self::assertSame('', self::kind($this->send(new Facts('GET', '/login', peer: '203.0.113.9'), $options)));
    }

    /** @return iterable<string, array{array<string, mixed>, int, callable(int): array<string, mixed>, int}> */
    public static function forms(): iterable
    {
        yield 'the phone is being corrected' => [[], 8, static fn (int $i): array => ['phone' => '0100123' . (1000 + $i)], 8];
        yield 'the address still has its limit' => [[], 20, static fn (int $i): array => ['phone' => '0100123' . (1000 + $i)], 12];
        yield 'guesses' => [[], 8, static fn (int $i): array => ['password' => "guess $i"], 3];
        yield 'a second step' => [[], 8, static fn (int $i): array => ['code' => "x$i"], 3];
        yield 'a second step under another name' => [[], 8, static fn (int $i): array => ['step' => 1000 + $i], 3];
        yield 'the postal code is being corrected' => [[], 8, static fn (int $i): array => ['postalCode' => (string) (11000 + $i)], 8];
        yield 'a code sent to the phone' => [[], 8, static fn (int $i): array => ['phone_code' => 1000 + $i], 3];
        yield 'one password on many accounts' => [[], 20, static fn (int $i): array => ['email' => "u$i@x"], 12];
        yield 'a path set aside' => [['paths' => ['/form' => ['brute-force']]], 20, static fn (int $i): array => ['password' => "weak $i"], 20];
    }

    /** @param array<string, mixed> $options */
    #[DataProvider('forms')]
    public function testAFormSentAgainWithTheSamePasswordIsNoNewGuess(array $options, int $count, callable $change, int $answered): void
    {
        foreach (['203.0.113.1' => 400, '203.0.113.2' => 422] as $ip => $status) {
            $kinds = array_map(fn (int $i): string => self::kind($this->send(new Facts('POST', '/form', peer: $ip,
                body: [...$change($i), ...array_diff_key(['email' => 'mona@x', 'password' => 'Long-pass 1'], $change($i))]), $options + ['loginLimit' => 3], new Reply($status))), range(1, $count));
            self::assertCount($answered, array_keys($kinds, '', true), (string) $status);
        }
    }

    public function testNobodyCanWorkOutWhichGuessesShareAMark(): void
    {
        $marks = array_map(static fn (string $key): string => Login::mark(new Facts(body: ['email' => 'a@x', 'password' => 'guess195']), ['a@x'], $key), ['1', '2', '3']);
        self::assertGreaterThan(1, count(array_unique($marks)));
        [$here, $again, $there] = array_map(fn (string $dir): string => (new Store($dir, static fn (): bool => true))->secret(), [$this->dir, $this->dir, "$this->dir/b"]);
        self::assertSame(32, strlen($here));
        self::assertSame($here, $again);
        self::assertNotSame($here, $there);
        unlink("$this->dir/b/secret");
        rmdir("$this->dir/b");
    }

    public function testGuessingPasswordsUnderOtherNames(): void
    {
        $options = ['loginLimit' => 2];
        $try = fn (string $path, array $body, string $ip): string => self::kind($this->send(new Facts('POST', $path, body: $body, peer: $ip), $options, new Reply(401)));
        foreach (['/login', '/%6Cogin', '/login///', '/login.php/x'] as $i => $path) {
            self::assertSame($i < 2 ? '' : 'login_locked_by_wiqa', $try($path, ['email' => 'a@x', 'password' => 'x'], '203.0.113.1'));
        }
        foreach (range(0, 3) as $i) {
            self::assertSame($i < 2 ? '' : 'login_locked_by_wiqa', $try('/login', ['username' => "junk$i", 'email' => 'a@x', 'password' => 'x'], '203.0.113.2'));
            $many = array_map(static fn (int $j): array => ['email' => "junk$i-$j"], range(1, 20));
            self::assertSame($i < 2 ? '' : 'login_locked_by_wiqa', $try('/login', ['a' => $many, 'email' => 'a@x', 'password' => 'x'], '203.0.113.3'));
        }
    }

    public function testManyGuessesAtOnce(): void
    {
        $wiqa = new Wiqa(['mode' => 'block', 'stateDir' => $this->dir, 'loginLimit' => 5], static fn (string $line): bool => true);
        $open = static function (string $who) use ($wiqa): Visit {
            $visit = new Visit($wiqa, new Facts('POST', '/login', body: ['email' => $who, 'password' => 'x'], peer: '203.0.113.9'));
            Door::open($visit);
            return $visit;
        };
        $asked = array_filter(array_map(static fn (int $i): Visit => $open('a@x'), range(1, 50)), static fn (Visit $visit): bool => $visit->answer === null);
        self::assertCount(5, $asked);
        foreach ($asked as $visit) {
            Door::countLogin($visit, true);
        }
        self::assertNull($open('a@x')->answer, 'logins that worked lock nobody');
    }

    /** @return iterable<string, array{Facts, string}> */
    public static function mislabelled(): iterable
    {
        foreach (['application/x-www-form-urlencoded', 'application/x-www-form-urlencoded json', 'application/x-www-form-urlencoded, application/json', 'text/plain'] as $type) {
            foreach (['nosql-operator' => '{"email":"a@b.c","password":{"$ne":null}}', 'xss' => '{"comment":"<script>alert(1)</script>"}'] as $kind => $json) {
                parse_str(str_starts_with($type, 'text') ? '' : $json, $parsed);
                $stream = fopen('php://memory', 'w+b');
                fwrite($stream, $json);
                rewind($stream);
                yield "$kind as $type" => [new Facts(...Facts::rest($parsed, $type, $stream), method: 'POST', body: $parsed), $kind];
            }
        }
        $stream = fopen('php://memory', 'w+b');
        fwrite($stream, 'password[$ne]=1');
        rewind($stream);
        yield 'a form sent with PUT' => [new Facts(...Facts::rest([], 'application/x-www-form-urlencoded', $stream), method: 'PUT', body: []), 'nosql-operator'];
        $stream = fopen('php://memory', 'w+b');
        fwrite($stream, "a=\0&password[\$ne]=1");
        rewind($stream);
        yield 'a form with NUL, which PHP 8.6 does not read' => [new Facts(...Facts::rest([], 'application/x-www-form-urlencoded', $stream), method: 'PUT', body: []), 'nosql-operator'];
    }

    #[DataProvider('mislabelled')]
    public function testABodyThatIsNotWhatItsTypeSays(Facts $facts, string $kind): void
    {
        self::assertSame($kind, self::kind($this->send($facts)));
        self::assertNotSame([], $facts->bodies());
    }

    /** @return iterable<string, array{string, string, bool}> */
    public static function redirects(): iterable
    {
        foreach (['https://evil.example', '//evil.example/x', '/\evil.example', "https:/\\evil.example", 'https://shop.example@evil.example', "\thttps://evil.example"] as $to) {
            yield $to => [$to, $to, true];
        }
        yield 'only the host' => ['evil.example', 'https://evil.example/x', true];
        yield 'script' => ['data:,x', 'data:,x', true];
        yield 'own path' => ['/home', '/home', false];
        yield 'own site' => ['https://shop.example/home', 'https://shop.example/home', false];
        yield 'chosen by the app' => ['google', 'https://accounts.google.example/o', false];
        yield 'declared' => ['https://a.pay.example/x', 'https://a.pay.example/x', false];
    }

    #[DataProvider('redirects')]
    public function testRedirects(string $sent, string $location, bool $refused): void
    {
        $facts = new Facts(query: ['next' => $sent], headers: ['host' => 'shop.example']);
        $answer = $this->send($facts, ['redirectHosts' => ['.pay.example']], new Reply(302, ['location' => [$location]]));
        self::assertSame($refused ? 'open-redirect' : '', self::kind($answer));
    }

    public function testErrorPagesThatShowCode(): void
    {
        $pages = [
            "#0 /app/src/x.php(12): f()", 'Fatal error: x in <b>/app/x.php</b> on line <b>12</b>', '{"file":"\/app\/x.php","line":12}', 'SQLSTATE[42S02]: no such table',
            'RuntimeException in C:\app\x.php:12',
        ];
        foreach ($pages as $page) {
            $answer = $this->send(new Facts(), [], new Reply(500, [], static fn (): string => "<p>$page</p>"));
            self::assertSame('server_error', self::kind($answer), $page);
            self::assertStringNotContainsString('app', $answer->body);
        }
        self::assertNull($this->send(new Facts(), ['hideErrors' => false], new Reply(500, [], static fn (): string => $pages[0])));
        self::assertNull($this->send(new Facts(), [], new Reply(500, [], static fn (): string => 'Something broke in our shop.php page')));
        self::assertNull($this->send(new Facts(), [], new Reply(200, [], static fn (): string => $pages[0])));
    }

    public function testWeaknessesAreSaidOnce(): void
    {
        $reply = new Reply(200, [
            'set-cookie' => ['PHPSESSID=1; path=/', 'XSRF-TOKEN=1', 'sid=1; HttpOnly; Secure', 'theme=1'],
            'access-control-allow-origin' => ['*'], 'access-control-allow-credentials' => ['true'],
        ]);
        foreach ([1, 2] as $_) {
            $this->send(new Facts(https: true), [], $reply);
        }
        self::assertSame(['cors-credentials-*', 'cookie-without-httponly:PHPSESSID', 'cookie-without-secure:PHPSESSID'],
            array_map(static fn (string $line): string => explode(' ', explode('op=', $line)[1])[0], $this->log));
    }

    public function testAFileThatIsSent(): void
    {
        $facts = new Facts(query: ['f' => '../../secret.txt']);
        self::assertSame('path-traversal', self::kind($this->send($facts, [], new Reply(200, file: '/app/files/../../secret.txt'))));
    }

    public function testNothingIsKeptWhereNothingCanBeWritten(): void
    {
        touch($this->dir);
        $attack = new Facts(query: ['q' => '<script>x()</script>'], peer: '203.0.113.9');
        self::assertSame('xss', self::kind($this->send($attack, ['banAfter' => 1])));
        self::assertNull($this->send(new Facts(peer: '203.0.113.9'), ['banAfter' => 1]));
        self::assertNotEmpty(preg_grep('/cannot write in/', $this->log));
        unlink($this->dir);
    }

    public function testAnAddressThatIsNoHostIsAPath(): void
    {
        $ask = fn (string $sent, string $opened): string => self::kind($this->send(new Facts(query: ['url' => $sent]), [], null, static function () use ($opened): void {
            try {
                Wiqa::url($opened);
            } catch (\Wiqa\Blocked) { // the answer says why
            }
        }));
        foreach (['file:///etc/passwd', ' FILE:///etc/passwd', 'file://localhost/etc/passwd', 'php://filter/resource=/etc/passwd', 'data:text/plain,x', '../../etc/passwd', '/etc/passwd'] as $url) {
            self::assertSame('path-traversal', $ask($url, $url), $url);
        }
        foreach (['127.0.0.1', '127.0.0.1:6379/x', 'localhost', '::1', '[::1]:80', 'gopher://127.0.0.1:6379/_x', 'ftp://127.0.0.1/'] as $url) {
            self::assertSame('ssrf', $ask($url, $url), $url);
        }
        foreach (['8.8.8.8', 'https://8.8.8.8/a/../b?file=x', 'photo.png', 'قهوة'] as $url) {
            self::assertSame('', $ask($url, $url), $url);
        }
        // the app's own, whatever was sent
        self::assertSame('', $ask('/etc/hosts', 'file:///app/config.json'));
        self::assertSame('', $ask('8.8.8.8', '127.0.0.1:6379'));
    }

    public function testNamesThatNoHostCanHaveStopNothing(): void
    {
        foreach (["a\0b.invalid", "\u{AD}", "\u{200B}", str_repeat('a', 300) . '.invalid'] as $host) {
            $answer = $this->send(new Facts(query: ['url' => "http://$host/"]), [], null, static function () use ($host): void {
                Wiqa::url("http://$host/");
            });
            self::assertNull($answer);
        }
    }

    public function testAFileThatCannotBeOpenedStopsNothing(): void
    {
        // the system says it is there, and it is gone or closed to us when it is opened
        $gone = new class () {
            public mixed $context = null;

            /** @return array<string, int> */
            public function url_stat(string $path, int $flags): array
            {
                return ['mode' => 0100644, 'size' => 1];
            }

            public function stream_open(string $path, string $mode, int $options, ?string &$opened): bool
            {
                return false;
            }
        };
        stream_wrapper_register('wiqagone', $gone::class);
        // Laravel and Symfony turn a warning into an error page; PHPUnit lets PHP keep quiet about some
        $level = error_reporting(E_ALL);
        set_error_handler(static fn (int $level, string $text): bool => (error_reporting() & $level) !== 0 && throw new \ErrorException($text));
        try {
            self::assertTrue(is_file('wiqagone://a.png'));
            self::assertNull((new SentFile('file', 'a.png', 'image/png', 'wiqagone://a.png'))->stream());
        } finally {
            restore_error_handler();
            error_reporting($level);
            stream_wrapper_unregister('wiqagone');
        }
    }
}
