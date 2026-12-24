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

    /** @param array<string, string> $payload */
    public static function json(int $status, array $payload): self
    {
        $body = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        return new self($status, ['Content-Type' => 'application/json; charset=utf-8', 'Cache-Control' => 'no-store'], $body);
    }
}
