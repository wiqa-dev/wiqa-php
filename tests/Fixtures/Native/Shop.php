<?php

declare(strict_types=1);

namespace Wiqa\Tests\Fixtures\Native;

/** Code of an app that calls PHP's own functions, for NativeTest. */
final class Shop
{
    /** @return array{string|false, list<string>, int} */
    public function lines(string $line): array
    {
        $last = exec($line, $output, $code);
        return [$last, $output, $code];
    }

    public function started(string|array $command): string
    {
        $process = proc_open(env_vars: null, command: $command, descriptor_spec: [1 => ['pipe', 'w']], pipes: $pipes);
        $answer = trim((string) stream_get_contents($pipes[1]));
        proc_close($process);
        return $answer;
    }

    public function page(string $path): string|false
    {
        return file_get_contents($path);
    }

    public function byName(string $path): string|false
    {
        return @File_Get_Contents(length: 5, filename: $path);
    }

    public function kept(string $from, string $to): bool
    {
        return copy($from, $to);
    }

    public function fetched(string $url, bool $later): string
    {
        $handle = $later ? curl_init() : curl_init($url);
        $later && curl_setopt_array($handle, [CURLOPT_RETURNTRANSFER => true, CURLOPT_URL => $url]);
        return (string) curl_getinfo($handle, CURLINFO_EFFECTIVE_URL);
    }

    public function around(string $path): string|false
    {
        return \file_get_contents($path);
    }

    /** A method of the same name is the app's own. */
    public function file(string $name): string
    {
        return "own $name";
    }

    public function made(string $text, array $options = []): mixed
    {
        return unserialize($text, $options);
    }

    /** @return list<string> */
    public function hashed(string $password): array
    {
        return [md5($password), sha1("salt$password"), hash('md5', $password), hash('sha256', $password)];
    }

    public function signed(string $data, string $key): string
    {
        return hash_hmac('sha256', $data, $key);
    }

    public function own(): string
    {
        return $this->file('../../etc/passwd');
    }
}
