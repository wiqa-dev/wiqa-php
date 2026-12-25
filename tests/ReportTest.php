<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Facts;
use Wiqa\Report\Command;
use Wiqa\Wiqa;

final class ReportTest extends TestCase
{
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/wiqa-report-' . bin2hex(random_bytes(5));
        mkdir($this->dir);
    }

    protected function tearDown(): void
    {
        array_map(unlink(...), glob("$this->dir/*") ?: []);
        rmdir($this->dir);
    }

    /**
     * @param list<string> $arguments
     * @return array{int, string} the exit code and what was written
     */
    private function command(array $arguments): array
    {
        $stream = fopen('php://memory', 'w+b');
        $code = Command::run($arguments, $stream, $stream);
        rewind($stream);
        return [$code, (string) stream_get_contents($stream)];
    }

    public function testAReportOfWhatWiqaWrote(): void
    {
        $wiqa = new Wiqa(['mode' => 'block', 'stateDir' => null, 'eventsFile' => "$this->dir/events.jsonl"], static fn (string $line): bool => true);
        foreach (['/a', '/<b>'] as $path) {
            $facts = new Facts(path: $path, query: ['q' => ['$ne' => 'typed-by-the-attacker']], target: '/', peer: '203.0.113.5');
            $wiqa->begin(static fn (): Facts => $facts)?->leave();
        }
        file_put_contents("$this->dir/events.jsonl", "cut in the mid\nnull\n{\"time\":\"2001-01-01\",\"kind\":\"xss\"}\n", FILE_APPEND);

        [$code, $said] = $this->command(['report', "$this->dir/events.jsonl", '--site', 'متجر & شاي', '--month', gmdate('Y-m'), '-o', "$this->dir/out.html"]);
        self::assertSame([0, "$this->dir/out.html: 2 attempts, 2 blocked\n"], [$code, $said]);
        $page = (string) file_get_contents("$this->dir/out.html");
        foreach (['متجر &amp; شاي', 'حقن أوامر MongoDB', '/&lt;b&gt;', '<b>1</b><span>عنوان مختلف حاول</span>'] as $part) {
            self::assertStringContainsString($part, $page);
        }
        self::assertStringNotContainsString('typed-by-the-attacker', $page);
    }

    /** @return iterable<array{list<string>, string}> */
    public static function mistakes(): iterable
    {
        yield [[], 'report'];
        yield [['report'], 'which events file'];
        yield [['report', 'x', '--month', '2026-13'], '--month must look like'];
        yield [['report', 'x', '--site'], '--site needs a value'];
        yield [['report', 'x', '--color'], 'what is --color'];
        yield [['report', '/none/at/all'], 'no events file'];
    }

    /** @param list<string> $arguments */
    #[DataProvider('mistakes')]
    public function testMistakesAreExplained(array $arguments, string $said): void
    {
        [$code, $text] = $this->command($arguments);
        self::assertSame(2, $code);
        self::assertStringContainsString($said, $text);
    }
}
