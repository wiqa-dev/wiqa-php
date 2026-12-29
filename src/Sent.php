<?php

declare(strict_types=1);

namespace Wiqa;

/** Goes through all that a request sent. What is made of each text is up to who reads it: Inputs, or Glance. */
abstract class Sent
{
    protected const MOST_DEPTH = 256;
    /** Path parameters start this early at the latest. */
    private const MOST_SEGMENTS = 32;

    protected string $overflow = '';

    /** More that turned out to be the user's: the parameters of the route that was found, or a request inside this one. */
    public function add(mixed $sent): void
    {
        if (!$sent instanceof Facts) {
            $this->walk($sent, 0);
            return;
        }
        $this->walk($sent->query, 0);
        $this->walk($sent->body, 0);
        $this->walk($sent->pairs, 0);
        $this->text($sent->text, 0);
        $this->path($sent->path);
        $this->text($sent->target, 0);
        $this->walk(Facts::pairs(explode('?', $sent->target, 2)[1] ?? ''), 0);
        $this->walk($sent->cookies, 0);
        foreach ($sent->files as $file) {
            $this->walk([$file->field, $file->name, $file->folders, $file->type], 0);
        }
        foreach ($sent->headers as $name => $value) {
            if ($name !== 'cookie') {
                $this->text($value, 0); // apps log the browser, the address before the proxy... and build queries from them
            }
            if ($name === 'authorization' && strncasecmp($value, 'basic ', 6) === 0) {
                $this->walk(explode(':', (string) base64_decode(substr($value, 6)), 2), 0);
            }
        }
        $this->overflow = $this->overflow === '' ? $sent->overflow : $this->overflow;
    }

    /** @param int $decoded how far inside another text it was */
    abstract protected function text(string $sent, int $decoded): void;

    abstract protected function number(int|float $sent): void;

    protected function walk(mixed $node, int $depth, int $decoded = 0): void
    {
        if ($this->overflow !== '') {
            return;
        }
        if ($depth > self::MOST_DEPTH) {
            $this->overflow = 'too-deep';
        } elseif (is_string($node)) {
            $this->text($node, $decoded);
        } elseif (is_int($node) || is_float($node)) {
            $this->number($node);
        } elseif (is_array($node) || $node instanceof \stdClass) {
            foreach ((array) $node as $key => $value) {
                if (is_string($key)) {
                    $this->text($key, $decoded);
                }
                $this->walk($value, $depth + 1, $decoded);
            }
        }
    }

    private function path(string $path): void
    {
        $this->text(rawurldecode($path), 0);
        $segments = explode('/', trim($path, '/'));
        foreach ($segments as $segment) {
            $this->text(rawurldecode($segment), 0);
        }
        // a parameter may take in the rest of the path, slashes and all: /page/{slug} with slug = .*
        for ($i = 1; $i < min(count($segments) - 1, self::MOST_SEGMENTS); $i++) {
            $this->text(rawurldecode(implode('/', array_slice($segments, $i))), 0);
        }
    }
}
