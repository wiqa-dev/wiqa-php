<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\TestCase;

/** lib/together.php holds what stands in src, and a server that keeps what it read takes it from there. */
final class TogetherTest extends TestCase
{
    public function testItIsMadeFromTheFilesAsTheyAre(): void
    {
        exec(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(dirname(__DIR__) . '/tools/together.php') . ' --check', $lines, $code);

        self::assertSame(0, $code, 'run: php tools/together.php');
    }

    public function testAServerWithOpcacheTakesTheClassesFromIt(): void
    {
        $server = Server::start('block');

        [$status, $body] = $server->ask('/loaded');
        $server->stop();

        self::assertSame(200, $status);
        // nginx and Apache have opcache, see tests/smoke/servers.sh; PHP's own server where php.ini or the build has it
        self::assertContains($body, getenv('WIQA_SERVERS') ? ['1 together.php'] : ['1 together.php', '0 Visit.php', 'off Visit.php']);
    }
}
