<?php

declare(strict_types=1);

namespace Wiqa;

/** A response Wiqa sends in place of the app's. */
final readonly class Answer
{
    /** @param array<string, string> $headers */
    private function __construct(public int $status, public array $headers, public string $body)
    {
    }

    /**
     * @param array<string, string> $payload
     * @param array<string, string> $headers
     */
    public static function json(int $status, array $payload, array $headers = []): self
    {
        $body = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        return new self($status, ['Content-Type' => 'application/json; charset=utf-8', 'Cache-Control' => 'no-store'] + $headers, $body);
    }

    /** Not now, but again after so many seconds. */
    public static function later(int $status, string $error, string $message, int $seconds, string $reference): self
    {
        return self::json($status, [
            'detail' => str_replace('{minutes}', (string) max(1, (int) round($seconds / 60)), $message),
            'error' => $error,
            'reference' => $reference,
        ], ['Retry-After' => (string) $seconds]);
    }
}
