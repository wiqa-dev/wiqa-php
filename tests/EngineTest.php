<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Engine\Detect;
use Wiqa\Engine\Hosts;
use Wiqa\Engine\Path;
use Wiqa\Engine\Records;
use Wiqa\Engine\Shell;
use Wiqa\Engine\Sql;
use Wiqa\Engine\Template;
use Wiqa\Engine\Upload;
use Wiqa\Engine\Written;

/** The rules besides SQL, a few cases each. tools/compare-checks.php holds them against the Rust engine by the thousand. */
final class EngineTest extends TestCase
{
    /** @return iterable<string, array{string, string, bool, bool}> */
    public static function commands(): iterable
    {
        yield 'separator' => ['convert a.png; id out.png', 'a.png; id', false, true];
        yield 'substitution' => ['echo "$(id)"', '$(id)', false, true];
        yield 'inside single quotes' => ["echo 'a; id'", 'a; id', false, false];
        yield 'leaves its quotes' => ["echo 'x'; id; ''", "x'; id; '", false, true];
        yield 'a word' => ['convert a.png b.png', 'a.png', false, false];
        yield 'windows' => ['ping a & whoami', 'a & whoami', true, true];
    }

    #[DataProvider('commands')]
    public function testCommands(string $line, string $user, bool $windows, bool $found): void
    {
        self::assertSame($found, Shell::check($line, [$user], $windows) !== null);
    }

    public function testArguments(): void
    {
        self::assertNotNull(Shell::checkArguments(['git', 'clone', '--upload-pack=id'], ['--upload-pack=id']));
        self::assertNull(Shell::checkArguments(['git', 'clone', '--', '--upload-pack=id'], ['--upload-pack=id']));
        self::assertNull(Shell::checkArguments(['echo', 'a; id'], ['a; id']));
    }

    public function testPaths(): void
    {
        $finds = static fn (string $path, string $user): bool => Path::check($path, Path::suspects([$user])) !== null;
        self::assertTrue($finds('/app/files/../../etc/passwd', '../../etc/passwd'));
        self::assertTrue($finds('/etc/passwd', '/etc/passwd'));
        self::assertFalse($finds('/app/files/تقرير.pdf', 'تقرير.pdf'));
        self::assertFalse($finds('/app/files/a/../b', 'a/../b'));
    }

    public function testHosts(): void
    {
        foreach (['2130706433', '0x7f.1', '127.1', '[::ffff:127.0.0.1]', '0177.0.0.1'] as $spelling) {
            self::assertArrayHasKey('127.0.0.1', Hosts::named(["http://$spelling/"]), $spelling);
        }
        self::assertSame('loopback', Hosts::inside(Hosts::clean('[::ffff:127.0.0.1]')));
        self::assertNotNull(Hosts::inside('169.254.169.254'));
        self::assertNull(Hosts::inside('93.184.216.34'));
        self::assertSame(['pay.example.com' => true], Hosts::named(['see https://pay.example.com/x', 'db', 'hello world']));
    }

    public function testMarkupAndPatterns(): void
    {
        foreach (['<img src=x onerror=alert(1)>', '<script>x</script>', '<a href="java&#115;cript:x">'] as $attack) {
            self::assertTrue(Detect::xssRisk($attack), $attack);
        }
        foreach (['a < b and c > d', '<b>bold</b>', 'I <3 you', 'onclick = nice'] as $text) {
            self::assertFalse(Detect::xssRisk($text), $text);
        }
        self::assertTrue(Detect::regexRisk('(a+)+$'));
        self::assertFalse(Detect::regexRisk('(a+)b'));
    }

    public function testTemplates(): void
    {
        self::assertNotNull(Template::check('Hello {{ system("id") }}', ['{{ system("id") }}'], 'blade'));
        self::assertNotNull(Template::check('Hello @php(system("id"))', ['@php(system("id"))'], 'blade'));
        self::assertNotNull(Template::check('Hi {{ _self.env }}', ['{{ _self.env }}'], 'jinja'));
        self::assertNull(Template::check('Hello {{ $name }}, from mona@example.com', ['mona@example.com'], 'blade'));
        self::assertNull(Template::check('Dear {{ name }}', ['Dear {{ name }}'], 'jinja'));
    }

    public function testUploads(): void
    {
        $png = "\x89PNG\r\n\x1A\n\0\0\0\rIHDR" . str_repeat("\0", 40);
        self::assertNull(Upload::check('me.png', 'image/png', $png));
        self::assertNull(Upload::check('notes.txt', 'text/plain', 'plain words'));
        foreach (['me.php', 'me.php.png', 'me.phtml', 'me.svg'] as $name) {
            self::assertNotNull(Upload::check($name, 'image/png', "$png<?php system(\$_GET[0]); ?><svg onload=alert(1)>"), $name);
        }
        self::assertNotNull(Upload::check('me.png', 'image/png', "$png<?php system(1); ?>"));
    }

    public function testRecords(): void
    {
        $of = static fn (string $sql, string $dialect = 'mysql'): array => Records::of($sql, $dialect, 'orders');
        self::assertSame(['p1'], $of('update orders set a = ? where id = ?')[0]->conditions[0][1]);
        self::assertSame(['p0', 'p1'], $of('select * from orders where id in (?, ?)')[0]->conditions[0][1]);
        self::assertTrue($of('select * from orders where id = ? or id = ?')[0]->conditions[0][2], 'an arm of an OR');
        self::assertContains('user_id', $of('delete from orders where id = ? and user_id = ?')[0]->mentioned);
        self::assertSame("p0\x1Fsigned", $of('select * from orders where id = cast(? as signed)')[0]->conditions[0][1][0]);
        self::assertStringStartsWith("p0\x1F", $of('select * from orders where id = CAST($1::text AS integer)', 'postgresql')[0]->conditions[0][1][0]);
        self::assertSame([], $of('select * from people where id = ?'));
    }

    public function testWhatAStatementWrites(): void
    {
        self::assertSame([['a', 1], ['role', 'x'], ['c', "it's"], ['d', '-5']], Written::by("update t set a = ?, `role` = ?, c = 'it''s', d = -5 where id = ?", 'mysql', [1, 'x', 9]));
        self::assertSame([['a', 1], ['role', 2], ['a', 3], ['role', 4]], Written::by('insert into "s"."t" ("a", "role") values (?, ?), (?, ?)', 'sqlite', [1, 2, 3, 4]));
        self::assertSame([['role', 'x']], Written::by('insert into t (role) values (:r)', 'mysql', ['r' => 'x']));
        self::assertSame([['a', 'now'], ['b', 2]], Written::by('insert into t (a, b) values (now(3, 4), ?)', 'mysql', [2]));
    }

    public function testPostgresStringsInDollars(): void
    {
        self::assertNull(Sql::check("select * from t where a = \$\$x' or 1=1\$\$", ["x' or 1=1"], 'postgresql'));
        self::assertNotNull(Sql::check('select * from t where a = $$x$$ or 1=1--$$', ['x$$ or 1=1--'], 'postgresql'));
        self::assertNotNull(Sql::check('select /* /* */ x */ 1', ['*/ x */ 1'], 'postgresql'));
    }
}
