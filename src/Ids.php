<?php

declare(strict_types=1);

namespace Wiqa;

/** The ids the user named records by: parts of the path, and fields whose name says so (id, order_id, ids[], userId). */
final class Ids
{
    private const NAME = '/(^|[_\-.])(?:[iI][dD][sS]?|[pP][kK]|[uU][uU][iI][dD]|[uU][iI][dD])$|[a-z](Id|Ids|ID|IDs|Uuid|UUID)$/D';
    private const HEX = '/^\{?[0-9a-f]{8}-?(?:[0-9a-f]{4}-?){3}[0-9a-f]{12}\}?$|^[0-9a-f]{24}$/iD';
    private const MOST_DEPTH = 256;

    /** @var array<int|string, true> */
    private array $values = [];

    public static function of(Visit $visit): self
    {
        return $visit->derived('ids', static function () use ($visit): self {
            $ids = new self();
            foreach ($visit->sent() as $facts) {
                foreach (explode('/', $facts->path) as $part) {
                    $ids->add(rawurldecode($part));
                }
                $ids->collect($facts->query, false, 0);
                foreach ($facts->bodies() as $body) {
                    $ids->collect($body, false, 0);
                }
            }
            return $ids;
        });
    }

    public function has(mixed $value): bool
    {
        return (is_int($value) || is_string($value) || $value instanceof \Stringable) && isset($this->values[(string) $value]);
    }

    private function collect(mixed $node, bool $named, int $depth): void
    {
        if (is_array($node) && $depth <= self::MOST_DEPTH) {
            foreach ($node as $name => $value) {
                // orders[5] = ...: a list names what the field around it does
                $this->collect($value, is_int($name) ? $named : preg_match(self::NAME, $name) === 1, $depth + 1);
            }
        } elseif ($named && (is_string($node) || is_int($node))) {
            $this->add((string) $node);
            foreach (is_string($node) && str_contains($node, ',') ? explode(',', $node) : [] as $one) {
                $this->add($one); // ?ids=1,2,3 names three records
            }
        }
    }

    /** With the other ways to write the same record: "02001", " 2001", "2001abc" as PHP reads it, a UUID in capitals. */
    private function add(string $sent): void
    {
        $text = trim($sent);
        if ($text === '') {
            return;
        }
        $this->values[$sent] = $this->values[$text] = true;
        if (is_numeric($text[0]) || (strlen($text) > 1 && ($text[0] === '-' || $text[0] === '+'))) {
            $this->values[(string) (int) $text] = true;
        }
        if (preg_match(self::HEX, $text) === 1) {
            $text = trim(strtolower($text), '{}');
            $this->values[$text] = true;
            $hex = str_replace('-', '', $text);
            if (strlen($hex) === 32) {
                $this->values[$hex] = $this->values[(string) preg_replace('/^(.{8})(.{4})(.{4})(.{4})(.{12})$/', '$1-$2-$3-$4-$5', $hex)] = true;
            }
        }
    }
}
