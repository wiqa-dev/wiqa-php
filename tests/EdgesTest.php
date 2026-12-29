<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Guard\CommandGuard;
use Wiqa\Guard\PathGuard;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** Blanks at the ends of a text: nothing in most places, but a new line starts another command in a shell. */
final class EdgesTest extends TestCase
{
    protected function tearDown(): void
    {
        Visit::end();
    }

    private function stops(string $sent, callable $use, string ...$more): bool
    {
        $wiqa = new Wiqa(['mode' => 'block'], static function (string $line): void {
        });
        $wiqa->begin(static fn (): Facts => new Facts('POST', '/a', [], ['q' => $sent, ...$more]));
        try {
            $use();
            return false;
        } catch (Blocked) {
            return true;
        }
    }

    /** @return iterable<string, array{string, string, bool}> what is sent, the command of the app, is it an attack */
    public static function commands(): iterable
    {
        yield 'a new line first' => ["\nid", "ping -c 1 \nid", true];
        yield 'and a blank after it' => ["\n id", "ping -c 1 \n id", true];
        yield 'after a blank' => [" \nid", "ping -c 1  \nid", true];
        yield 'a new line of Windows' => ["\r\nid", "ping -c 1 \r\nid", true];
        yield 'at both ends' => ["\nid\n", "ping -c 1 \nid\n", true];
        yield 'at both ends, and rtrim()' => ["\nid\n", "ping -c 1 \nid", true];
        yield 'encoded twice' => ['%0Aid', "ping -c 1 \nid", true];
        yield 'last, with more of the command after it' => ["a\n", "ping a\n -c 1", true];
        yield 'last, and ltrim()' => [" a\n", "ping a\n -c 1", true];
        yield 'last, and nothing after it' => ["8.8.8.8\n", "ping -c 1 8.8.8.8\n", false];
        yield 'trimmed by the app' => ["\nreport\n", 'ls report', false];
        yield 'in quotes' => ["\nreport", "ls '\nreport'", false];
    }

    #[DataProvider('commands')]
    public function testANewLineAtTheEndOfATextInACommand(string $sent, string $command, bool $attack): void
    {
        self::assertSame($attack, $this->stops($sent, static fn () => CommandGuard::check(['sh', '-c', $command])));
    }

    public function testAPathTheUserChoseWithABlankAtItsEnd(): void
    {
        foreach (['/etc/passwd ', "/etc/passwd\t", ' /etc/passwd'] as $sent) {
            self::assertTrue($this->stops($sent, static fn () => PathGuard::check($sent)), json_encode($sent));
        }
        self::assertFalse($this->stops('report ', static fn () => PathGuard::check('/srv/app/report ')));
    }

    public function testAPathThatEndsAtTheRootRaisesNoWarning(): void
    {
        set_error_handler(static fn (int $n, string $message) => throw new \ErrorException($message));
        try {
            self::assertFalse($this->stops('/x/..', static fn () => PathGuard::check('C:/srv/app/report.pdf')));
            self::assertTrue($this->stops('/x/..', static fn () => PathGuard::check('/etc/passwd'), ...['p' => '/etc/passwd']));
        } finally {
            restore_error_handler();
        }
    }
}
