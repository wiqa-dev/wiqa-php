<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\TestCase;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Finding;
use Wiqa\LoggedPath;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** A secret in a link is not written to the log. The same cases as in the Node and Python packages. */
final class LoggedPathTest extends TestCase
{
    private const CASES = [
        ['/reset-password/aB3xY9kLm2', '/reset-password/***'],
        ['/password/reset/MQ/c5-abcdef/', '/password/reset/***/***/'],
        ['/email/verify/5/0a1b2c', '/email/verify/***/***'],
        ['/verifyEmail/xyz', '/verifyEmail/***'],
        ['/invite/accept', '/invite/***'],
        ['/api/v1/tokens/77', '/api/v1/tokens/***'],
        ['/magic-link/abc', '/magic-link/***'],
        ['/d/5f3a9c2e7b1d4f6a8c0e', '/d/***'],
        ['/d/7c9e6679-7425-40de-944b-e07fc1f90ae7', '/d/***'],
        ['/d/aB3-xY9k2Lm_q7Rs-1', '/d/***'],
        ['/d/aB3k9xYz-aB3k9xYz-1.pdf', '/d/***'],
        ['/s/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjEyfQ.x', '/s/***'],
        ['/', '/'],
        ['/orders/1234567890', '/orders/1234567890'],
        ['/users/42/edit', '/users/42/edit'],
        ['/products/iphone-15-pro-max-256gb', '/products/iphone-15-pro-max-256gb'],
        ['/blog/2026/12/29/best-coffee-machines-of-2026', '/blog/2026/12/29/best-coffee-machines-of-2026'],
        ['/posts/%D9%82%D9%87%D9%88%D8%A9-%D8%B9%D8%B1%D8%A8%D9%8A%D8%A9', '/posts/%D9%82%D9%87%D9%88%D8%A9-%D8%B9%D8%B1%D8%A8%D9%8A%D8%A9'],
        ['/منتجات/قهوة-عربية-محمصة-250', '/منتجات/قهوة-عربية-محمصة-250'],
        ['/preset/list', '/preset/list'],
        ['/tokenizer/docs', '/tokenizer/docs'],
        ['/d/a1b2c3d4xxxxxx😀', '/d/a1b2c3d4xxxxxx😀'],
        ['/files/../../etc/passwd', '/files/../../etc/passwd'],
    ];
    private const SECRET = 'aB3xY9kLm2';

    protected function tearDown(): void
    {
        Visit::end();
    }

    public function testSecretsAreHiddenAndOrdinaryPartsStay(): void
    {
        foreach (self::CASES as [$sent, $logged]) {
            self::assertSame($logged, (new LoggedPath([]))->of($sent));
        }
        $named = new LoggedPath(['/share/*']);
        self::assertSame('/share/***', $named->of('/share/summer'));
        self::assertSame('/share/summer/photos', $named->of('/share/summer/photos'));
        self::assertSame(300, strlen((new LoggedPath([]))->of('/' . str_repeat('x', 2000))));
        $this->expectExceptionMessage('hidePaths looks like');
        new LoggedPath(['share']);
    }

    public function testNeitherTheLogNorTheEventsFileHoldsTheSecret(): void
    {
        $events = (string) tempnam(sys_get_temp_dir(), 'wiqa');
        $log = '';
        $told = [];
        $wiqa = new Wiqa(['mode' => 'block', 'eventsFile' => $events, 'onFinding' => static function (Finding $finding, string $path) use (&$told): void {
            $told[] = $path;
        }], static function (string $line) use (&$log): void {
            $log .= "$line\n";
        });
        $path = '/reset/' . self::SECRET;
        $visit = $wiqa->begin(static fn (): Facts => new Facts('GET', $path));
        self::assertNotNull($visit);
        foreach ([new Finding('sql-injection', 'body.q', 'union'), new Finding('error-leak', $path, 'stack-trace')] as $finding) {
            try {
                $visit->handle($finding);
            } catch (Blocked) {
            }
        }
        $visit->note(new Finding('misconfig', $path, 'debug'));
        $written = (string) file_get_contents($events);
        unlink($events);
        self::assertSame(3, substr_count($log, "wiqa block"), $log);
        self::assertStringNotContainsString(self::SECRET, $log . $written);
        self::assertStringContainsString('/reset/*** ', $log);
        self::assertStringContainsString('/reset/***', $written);
        self::assertSame([$path, $path, $path], $told);
    }
}
