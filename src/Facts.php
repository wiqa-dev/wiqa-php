<?php

declare(strict_types=1);

namespace Wiqa;

/** What one request sent, as its framework read it. Arrays are copied only when somebody writes to them. */
final readonly class Facts
{
    private const MOST_BODY = 8_000_000;
    /** So much of a body tells whether it is a file or a text. */
    private const START = 1_024;
    private const CONTROLS = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0E\x0F\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1C\x1D\x1E\x1F";

    /**
     * @param string $path as the framework routes by it
     * @param array<mixed> $query
     * @param mixed $body the parsed form or JSON body
     * @param array<string, string> $cookies
     * @param array<string, string> $headers names in lower case
     * @param string|null $peer the visitor's address as the framework gives it
     * @param list<SentFile> $files
     * @param string $target the address as it was sent, with its query: apps keep it in their own log
     * @param string $overflow why the body could not be read whole, or ''
     * @param string $text a body that nobody parsed, as it came: the app may parse it by itself
     * @param list<string> $pairs the names and values of a form as they were sent
     * @param string|null $socket the address the connection came from: a proxy's, when there is one
     * @param string $unread why the body was not looked into, though it cannot hold what an app would parse
     */
    public function __construct(
        public string $method = 'GET',
        public string $path = '/',
        public array $query = [],
        public mixed $body = null,
        public array $cookies = [],
        public array $headers = [],
        public ?string $peer = null,
        public bool $https = false,
        public array $files = [],
        public string $target = '',
        public string $overflow = '',
        public string $text = '',
        public array $pairs = [],
        public ?string $socket = null,
        public string $unread = '',
    ) {
    }

    /**
     * The names and values of a query or a form as they were sent. PHP keeps the last of a repeated name, writes a.b as a_b
     * and stops at max_input_vars; an app that reads the text by itself gets them all.
     *
     * @return list<string>
     */
    public static function pairs(string $sent): array
    {
        $texts = [];
        foreach (explode('&', $sent) as $pair) {
            foreach (explode('=', $pair, 2) as $text) {
                $texts[] = urldecode($text);
            }
        }
        return $texts;
    }

    /**
     * What a body adds to the parsed one, for the constructor. Never the whole of a huge one is read: the app may be handing it
     * on piece by piece.
     *
     * @param mixed $parsed what the framework made of it
     * @param string $type the Content-Type header
     * @param resource|null $stream at the start of the body; it is put back there when it can be
     * @return array{text?: string, pairs?: list<string>, overflow?: string, unread?: string}
     */
    public static function rest(mixed $parsed, string $type, mixed $stream): array
    {
        if ($stream === null) {
            return [];
        }
        return self::restOf($parsed, $type, static function (int $most) use ($stream): string {
            $text = (string) stream_get_contents($stream, $most);
            if (stream_get_meta_data($stream)['seekable']) {
                rewind($stream);
            }
            return $text;
        });
    }

    /**
     * The same for a body that is no PHP stream.
     *
     * @param callable(int): string $read gives so many bytes at most
     * @return array{text?: string, pairs?: list<string>, overflow?: string, unread?: string}
     */
    public static function restOf(mixed $parsed, string $type, callable $read): array
    {
        $type = strtolower(trim(explode(';', $type, 2)[0]));
        if ($parsed !== [] && $parsed !== null && ($type === 'multipart/form-data' || str_ends_with($type, 'json'))) {
            return [];
        }
        $text = $read(self::MOST_BODY + 1);
        if (strlen($text) > self::MOST_BODY) {
            return self::isFile(substr($text, 0, self::START)) ? ['unread' => 'body-not-inspected'] : ['overflow' => 'too-much-text'];
        }
        $form = $type === 'application/x-www-form-urlencoded';
        $parts = $form && $text !== '' ? ['pairs' => self::pairs($text)] : [];
        // JSON may say that it is a form
        return $text !== '' && (!$form || str_contains('{[<', ltrim($text)[0] ?? ' ')) ? $parts + ['text' => $text] : $parts;
    }

    /**
     * Cookies by their names: PHP makes an array of a[b]=1, and an app reads that too.
     *
     * @param array<mixed> $cookies
     * @return array<string, string>
     */
    public static function cookies(array $cookies, string $inside = ''): array
    {
        $found = [];
        foreach ($cookies as $name => $value) {
            $name = $inside === '' ? (string) $name : "{$inside}[$name]";
            if (is_array($value)) {
                $found += self::cookies($value, $name);
            } elseif (is_string($value)) {
                $found[$name] = $value;
            }
        }
        return $found;
    }

    /** The body as an app would read it: a JSON text is often parsed whatever type it says it has. */
    public function parsed(): mixed
    {
        if (($this->body !== null && $this->body !== []) || !str_contains('{[', ltrim($this->text)[0] ?? ' ')) {
            return $this->body;
        }
        return json_decode($this->text, true, 512, JSON_BIGINT_AS_STRING) ?? $this->body;
    }

    private static function isFile(string $start): bool
    {
        return strcspn($start, self::CONTROLS) < strlen($start);
    }
}
