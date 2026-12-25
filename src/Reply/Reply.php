<?php

declare(strict_types=1);

namespace Wiqa\Reply;

/** The app's answer, as its framework is about to send it. */
final readonly class Reply
{
    /**
     * @param array<string, list<string>> $headers names in lower case
     * @param (\Closure(): string)|null $body null when it is not in memory
     * @param string|null $file the file on disk that is sent
     */
    public function __construct(public int $status, public array $headers = [], public ?\Closure $body = null, public ?string $file = null)
    {
    }
}
