<?php

declare(strict_types=1);

namespace Wiqa\Tests\Fixtures\Native\Own;

/** Declares unlink() beside the class, reads exec() from another file, and leaves the rest to PHP. */
final class Runner
{
    public function ran(string $line): string
    {
        require_once __DIR__ . '/functions.php';
        return exec($line) . unlink($line);
    }

    public function page(string $path): string|false
    {
        return file_get_contents($path);
    }

    /** No function of the namespace. */
    public function file_get_contents(string $path): string
    {
        return $path;
    }
}

function unlink(string $name): string
{
    return " kept $name";
}
