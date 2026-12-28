<?php

declare(strict_types=1);

namespace Wiqa;

/** An uploaded file: what the browser says about it, and where PHP put it. */
final readonly class SentFile
{
    /**
     * @param string|null $path null when there is no file on disk, and then $open gives its content
     * @param string $folders the name with its folders, when a whole folder was sent
     */
    public function __construct(
        public string $field,
        public string $name,
        public string $type,
        public ?string $path,
        public ?\Closure $open = null,
        public string $folders = '',
    ) {
    }

    /** @return resource|null null too when the file is gone by now: that is no reason to stop the page */
    public function stream(): mixed
    {
        if ($this->open !== null) {
            return ($this->open)();
        }
        $stream = $this->path === null || !is_file($this->path) ? false : @fopen($this->path, 'rb');
        return $stream === false ? null : $stream;
    }
}
