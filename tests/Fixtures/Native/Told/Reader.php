<?php

declare(strict_types=1);

namespace Wiqa\Tests\Fixtures\Native\Told;

/** Reads what PHP leaves behind where its own function is called. */
final class Reader
{
    public function status(string $url): ?string
    {
        @file_get_contents($url, false, stream_context_create(['http' => ['ignore_errors' => true]]));
        return $http_response_header[0] ?? null;
    }

    public function ran(string $line): string
    {
        return (string) exec($line);
    }
}
