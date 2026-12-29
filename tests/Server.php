<?php

declare(strict_types=1);

namespace Wiqa\Tests;

/** The page of tests/Fixtures/site.php behind PHP's own web server. */
final class Server
{
    private const TRIES = 100;

    /** @param resource $process */
    private function __construct(private mixed $process, public readonly int $port, private readonly string $dir)
    {
    }

    public static function start(string $mode): self
    {
        // "monitor=8081 block=8082": nginx or Apache with the same page runs there already, see tests/smoke/servers.sh
        if (preg_match("/\b$mode=(\d+)/", (string) getenv('WIQA_SERVERS'), $given) === 1) {
            return new self(null, (int) $given[1], '');
        }
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        $port = (int) substr((string) strrchr((string) stream_socket_get_name($socket, false), ':'), 1);
        fclose($socket);
        $dir = sys_get_temp_dir() . '/wiqa-plain-' . bin2hex(random_bytes(5));
        mkdir($dir);
        $quiet = ['file', "$dir/server.log", 'a'];
        $process = proc_open(
            [PHP_BINARY, '-d', 'display_errors=1', '-d', 'html_errors=0', '-d', 'output_buffering=0', '-S', "127.0.0.1:$port", __DIR__ . '/Fixtures/site.php'],
            [['pipe', 'r'], $quiet, $quiet],
            $pipes,
            $dir,
            ['WIQA_MODE' => $mode, 'WIQA_STATE' => "$dir/state"] + getenv(),
        );
        for ($i = 0; $i < self::TRIES; $i++) {
            $answers = @fsockopen('127.0.0.1', $port, $code, $text, 0.1);
            if ($answers !== false) {
                fclose($answers);
                $server = new self($process, $port, $dir);
                register_shutdown_function($server->stop(...)); // when a test ends the whole run
                return $server;
            }
            usleep(50_000);
        }
        throw new \RuntimeException("no server: " . file_get_contents("$dir/server.log"));
    }

    /**
     * @param array<string, mixed> $options of the http stream context
     * @return array{int, string, list<string>} status, body and headers
     */
    public function ask(string $path, array $options = []): array
    {
        $context = stream_context_create(['http' => $options + ['ignore_errors' => true, 'follow_location' => 0, 'timeout' => 20]]);
        $stream = fopen("http://127.0.0.1:$this->port$path", 'rb', false, $context);
        $headers = stream_get_meta_data($stream)['wrapper_data'];
        return [(int) explode(' ', $headers[0])[1], (string) stream_get_contents($stream), $headers];
    }

    public function stop(): void
    {
        if (!is_resource($this->process)) {
            return;
        }
        proc_terminate($this->process);
        proc_close($this->process);
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->dir);
    }
}
