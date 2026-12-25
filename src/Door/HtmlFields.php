<?php

declare(strict_types=1);

namespace Wiqa\Door;

use Wiqa\Finding;

/** Fields where people are meant to write HTML: ['/admin/posts' => ['content'], '/posts/*' => ['blocks.html']]. */
final readonly class HtmlFields
{
    /** @var list<array{list<string>, list<string>}> */
    private array $rules;

    /** @param array<mixed> $fields "*" stands for one part of the path */
    public function __construct(array $fields)
    {
        $rules = [];
        foreach ($fields as $route => $names) {
            if (!is_string($route) || !str_starts_with($route, '/') || !is_array($names)) {
                throw new \InvalidArgumentException("htmlFields looks like ['/admin/posts' => ['content']]");
            }
            $rules[] = [self::parts($route), array_values($names)];
        }
        $this->rules = $rules;
    }

    public function allow(string $path, Finding $finding): bool
    {
        if ($this->rules === [] || $finding->kind !== 'xss' || !str_starts_with($finding->location, 'body.')) {
            return false;
        }
        // blocks[2].html, blocks[2][html] and blocks.html name the same field
        $field = preg_replace(['/\[\d*\]/', '/\[([^\[\]]+)\]/', '/\.\d+(?=\.|$)/'], ['', '.$1', ''], substr($finding->location, strlen('body.')));
        $parts = self::parts($path);
        foreach ($this->rules as [$route, $names]) {
            if (in_array($field, $names, true) && self::fits($route, $parts)) {
                return true;
            }
        }
        return false;
    }

    /** @return list<string> */
    private static function parts(string $path): array
    {
        return explode('/', rtrim($path, '/'));
    }

    /**
     * @param list<string> $route
     * @param list<string> $parts
     */
    private static function fits(array $route, array $parts): bool
    {
        if (count($route) !== count($parts)) {
            return false;
        }
        foreach ($route as $i => $part) {
            if ($part === '*' ? $parts[$i] === '' : $part !== $parts[$i]) {
                return false;
            }
        }
        return true;
    }
}
