<?php

declare(strict_types=1);

namespace Wiqa;

/** What one request sent, as its framework read it. Arrays are copied only when somebody writes to them. */
final readonly class Facts
{
    /**
     * @param string $path as the framework routes by it
     * @param array<mixed> $query
     * @param mixed $body the parsed form or JSON body, or the text of a body of another type
     * @param array<string, string> $cookies
     * @param array<string, string> $headers names in lower case
     * @param array<mixed> $files what the browser says about each uploaded file: its name and type
     * @param string $target the address as it was sent, with its query: apps keep it in their own log
     * @param string $overflow why the body could not be read whole, or ''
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
}
