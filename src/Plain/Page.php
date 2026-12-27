<?php

declare(strict_types=1);

namespace Wiqa\Plain;

use Wiqa\Answer;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Reply\Reply;
use Wiqa\SentFile;
use Wiqa\Visit;
use Wiqa\Wiqa;

/**
 * A request that PHP itself answers. In block mode the page is held back until it ends, or until it is long, so that an answer can
 * take its place. In monitor mode nothing is held and nothing is sent: only what went out is looked at in the end.
 */
final class Page
{
    /** From so much on a page is sent while it is made. */
    private const MOST_HELD = 1_000_000;
    /** Answers that are to arrive while they are made. */
    private const LIVE = '~^(?:content-type:\s*text/event-stream|content-disposition:\s*attachment|x-accel-buffering:\s*no)~i';

    private string $held = '';
    private bool $sent = false;
    /** Did the app throw away what was held back, and the holding with it? */
    private bool $removed = false;
    /** Is the app done? */
    private bool $ended = false;

    private function __construct(private readonly Wiqa $wiqa, private readonly Visit $visit)
    {
    }

    public static function open(Wiqa $wiqa): void
    {
        if (PHP_SAPI === 'cli') {
            return; // a command, no request
        }
        $visit = $wiqa->begin(self::facts(...));
        if ($visit === null) {
            return;
        }
        if ($visit->answer !== null) {
            echo self::send($visit->answer);
            exit;
        }
        $page = new self($wiqa, $visit);
        // registered while the others run, this one comes after those of the app
        register_shutdown_function(static fn () => register_shutdown_function($page->end(...)));
        if (!$visit->blocks()) {
            return;
        }
        ob_start($page->show(...), 1); // each piece is handed over at once
        header_register_callback($page->sendHeaders(...));
        $before = set_exception_handler(null);
        set_exception_handler(static function (\Throwable $error) use ($page, $before): void {
            if ($error instanceof Blocked) {
                $page->refuse();
            } elseif ($before !== null) {
                $before($error);
            } else {
                set_exception_handler(null);
                throw $error; // as if nobody had caught it
            }
        });
    }

    /** What PHP sends for a part of the page. The headers are still to go before the first one. */
    private function show(string $part, int $phase): string
    {
        if (($phase & PHP_OUTPUT_HANDLER_CLEAN) !== 0) {
            $this->removed = ($phase & PHP_OUTPUT_HANDLER_FINAL) !== 0;
            $this->held = '';
            return '';
        }
        if ($this->sent) {
            return $this->visit->blocked() === null ? $part : '';
        }
        $first = $this->held === '';
        $this->held .= $part;
        if ($this->held === '' && !$this->ended) {
            $this->removed = ($phase & PHP_OUTPUT_HANDLER_FINAL) !== 0;
            return ''; // nothing goes out yet, and the app may still set headers
        }
        if (($phase & (PHP_OUTPUT_HANDLER_FINAL | PHP_OUTPUT_HANDLER_FLUSH)) === 0 && strlen($this->held) < self::MOST_HELD
            && !($first && preg_grep(self::LIVE, headers_list()) !== [])) {
            return '';
        }
        [$part, $this->held, $this->sent] = [$this->held, '', true];
        try {
            $answer = $this->wiqa->finish($this->visit, new Reply((int) http_response_code(), self::headers(), static fn (): string => $part));
        } catch (\Throwable) {
            self::status(500); // an answer that could not be judged is not sent in block mode
            return '';
        }
        return $answer === null || headers_sent() ? $part : self::send($answer);
    }

    /** When nothing is held back any more and nothing was sent, the headers alone are the answer. PHP sends them when no class can be loaded. */
    private function end(): void
    {
        $this->ended = true;
        if (!$this->visit->blocks()) {
            $this->wiqa->finish($this->visit, new Reply((int) http_response_code(), self::headers(), null));
        } elseif ($this->removed && !headers_sent()) {
            echo $this->sendHeaders();
        }
    }

    /**
     * The headers go out now. Usually the page was judged before; when the app threw the buffer away, as before a download, the
     * status and the headers are still judged here.
     *
     * @return string the body, when Wiqa answers
     */
    private function sendHeaders(): string
    {
        if ($this->sent) {
            return '';
        }
        $this->sent = true;
        try {
            $answer = $this->wiqa->finish($this->visit, new Reply((int) http_response_code(), self::headers(), null));
        } catch (\Throwable) {
            header_remove();
            self::status(500);
            return '';
        }
        return $answer === null ? '' : self::send($answer);
    }

    /** Nobody caught the refusal: the page ends here. */
    private function refuse(): void
    {
        if ($this->removed && !headers_sent() && $this->visit->blocked() !== null) {
            echo self::send($this->wiqa->refusal($this->visit->blocked(), $this->visit));
        }
    }

    private static function send(Answer $answer): string
    {
        header_remove();
        self::status($answer->status);
        foreach ($answer->headers as $name => $value) {
            header("$name: $value");
        }
        return $answer->body;
    }

    /** @return array<string, list<string>> */
    private static function headers(): array
    {
        $headers = [];
        foreach (headers_list() as $line) {
            [$name, $value] = explode(':', $line, 2) + [1 => ''];
            $headers[strtolower($name)][] = trim($value);
        }
        return $headers;
    }

    private static function facts(): Facts
    {
        $headers = [];
        foreach (function_exists('getallheaders') ? getallheaders() : [] as $name => $value) {
            $headers[strtolower((string) $name)] = (string) $value;
        }
        $target = (string) ($_SERVER['REQUEST_URI'] ?? '/');
        $body = fopen('php://input', 'rb');
        return new Facts(
            ...Facts::rest($_POST, $headers['content-type'] ?? '', $body === false ? null : $body),
            method: (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'),
            path: (string) preg_replace('~^[a-z][a-z0-9+.-]*://[^/]*~i', '', explode('?', $target, 2)[0]),
            query: $_GET,
            body: $_POST,
            cookies: Facts::cookies($_COOKIE),
            headers: $headers,
            peer: $_SERVER['REMOTE_ADDR'] ?? null,
            https: !in_array(strtolower((string) ($_SERVER['HTTPS'] ?? '')), ['', 'off'], true),
            files: iterator_to_array(self::files(), false),
            target: $target,
            socket: $_SERVER['REMOTE_ADDR'] ?? null,
        );
    }

    /** @return iterable<SentFile> */
    private static function files(): iterable
    {
        foreach ($_FILES as $field => $file) {
            yield from self::file((string) $field, $file['name'], $file['type'], $file['tmp_name'], $file['full_path'] ?? '');
        }
    }

    /** @return iterable<SentFile> files sent as f[a][] come as a tree of names, one of types and so on */
    private static function file(string $field, mixed $name, mixed $type, mixed $path, mixed $folders): iterable
    {
        if (!is_array($name)) {
            yield new SentFile($field, (string) $name, (string) $type, (string) $path, null, (string) $folders);
            return;
        }
        foreach ($name as $key => $one) {
            yield from self::file("{$field}[$key]", $one, $type[$key] ?? '', $path[$key] ?? '', is_array($folders) ? $folders[$key] ?? '' : '');
        }
    }

    /** http_response_code() leaves a whole status line as it is, such as WordPress's "HTTP/1.1 302 Found". */
    private static function status(int $code): void
    {
        $names = [400 => 'Bad Request', 403 => 'Forbidden', 413 => 'Content Too Large', 429 => 'Too Many Requests', 500 => 'Internal Server Error'];
        header(($_SERVER['SERVER_PROTOCOL'] ?? 'HTTP/1.1') . " $code " . ($names[$code] ?? 'Refused'), true, $code);
    }
}
