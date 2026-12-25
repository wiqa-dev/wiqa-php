<?php

declare(strict_types=1);

namespace Wiqa\Laravel;

use Illuminate\Filesystem\Filesystem;
use Wiqa\Guard\PathGuard;

/** The File facade, with each path judged right before it is opened. Storage disks refuse to leave their folder by themselves. */
final class GuardedFiles extends Filesystem
{
    public function get($path, $lock = false)
    {
        PathGuard::check((string) $path);
        return parent::get($path, $lock);
    }

    public function sharedGet($path)
    {
        PathGuard::check((string) $path);
        return parent::sharedGet($path);
    }

    public function getRequire($path, array $data = [])
    {
        PathGuard::check((string) $path);
        return parent::getRequire($path, $data);
    }

    public function requireOnce($path, array $data = [])
    {
        PathGuard::check((string) $path);
        return parent::requireOnce($path, $data);
    }

    public function lines($path)
    {
        PathGuard::check((string) $path);
        return parent::lines($path);
    }

    public function put($path, $contents, $lock = false)
    {
        PathGuard::check((string) $path);
        return parent::put($path, $contents, $lock);
    }

    public function replace($path, $content, $mode = null)
    {
        PathGuard::check((string) $path);
        parent::replace($path, $content, $mode);
    }

    public function append($path, $data, $lock = false)
    {
        PathGuard::check((string) $path);
        return parent::append($path, $data, $lock);
    }

    public function delete($paths)
    {
        $paths = is_array($paths) ? $paths : func_get_args();
        PathGuard::check(...array_map(strval(...), array_values($paths)));
        return parent::delete($paths);
    }

    public function move($path, $target)
    {
        PathGuard::check((string) $path, (string) $target);
        return parent::move($path, $target);
    }

    public function copy($path, $target)
    {
        PathGuard::check((string) $path, (string) $target);
        return parent::copy($path, $target);
    }

    public function deleteDirectory($directory, $preserve = false)
    {
        PathGuard::check((string) $directory);
        return parent::deleteDirectory($directory, $preserve);
    }
}
