<?php

declare(strict_types=1);

namespace Wiqa\Engine;

use Wiqa\Engine\Records\Reader;

/** What an INSERT or UPDATE writes, column by column. */
final class Written
{
    private const MOST_WRITTEN = 20_000;

    /**
     * @param array<int|string, mixed> $values bound to the statement: by place from 0, or by name
     * @return list<array{string, mixed}> the plain name of the column, and the bound value or the literal
     */
    public static function by(string $sql, string $dialect, array $values): array
    {
        $r = new Reader($sql, $dialect);
        if ($r->is(0, 'update')) {
            $set = $r->atTop(1, $r->count, ['set']);
            return $set === null ? [] : self::assigned($r, $set + 1, $values);
        }
        $into = $r->atTop(0, $r->count, ['into']);
        $open = null;
        for ($i = ($into ?? $r->count) + 1; $i < $r->count && $open === null; $i++) {
            $open = $r->is($i, '(') ? $i : null;
        }
        $close = $open === null ? null : $r->closes($open);
        if ($close === null || !$r->isAny($close + 1, ['values', 'value'])) {
            return [];
        }
        $columns = array_map(static fn (array $part): string => Reader::plain($r->text($part[0])), self::parts($r, $open + 1, $close));
        $found = [];
        for ($open = $close + 2; $r->is($open, '(') && ($end = $r->closes($open)) !== null; $open = $end + 2) {
            foreach (self::parts($r, $open + 1, $end) as $c => [$from]) {
                if (isset($columns[$c])) {
                    $found[] = [$columns[$c], self::value($r, $from, $values)];
                }
            }
            if (!$r->is($end + 1, ',') || count($found) > self::MOST_WRITTEN) {
                break;
            }
        }
        return $found;
    }

    /**
     * @param array<int|string, mixed> $values
     * @return list<array{string, mixed}>
     */
    private static function assigned(Reader $r, int $from, array $values): array
    {
        $end = $r->atTop($from, $r->count, ['where', 'returning', 'from', 'order', 'limit']) ?? $r->count;
        $found = [];
        foreach (self::parts($r, $from, $end) as [$start, $stop]) {
            for ($i = $start; $i < $stop && !$r->is($i, '='); $i++) {
                continue;
            }
            if ($i > $start && $i + 1 < $stop) {
                $found[] = [Reader::plain($r->text($i - 1)), self::value($r, $i + 1, $values)];
            }
        }
        return $found;
    }

    /** @return list<array{int, int}> what stands between the commas */
    private static function parts(Reader $r, int $from, int $to): array
    {
        [$parts, $start] = [[], $from];
        for ($i = $from; $i < $to; $i++) {
            if ($r->is($i, '(')) {
                $i = $r->closes($i) ?? $to;
            } elseif ($r->is($i, ',')) {
                $parts[] = [$start, $i];
                $start = $i + 1;
            }
        }
        $parts[] = [$start, $to];
        return array_values(array_filter($parts, static fn (array $part): bool => $part[0] < $part[1]));
    }

    /** @param array<int|string, mixed> $values */
    private static function value(Reader $r, int $at, array $values): mixed
    {
        $read = $r->value($at);
        $text = $read === null ? $r->text($at) : substr($read, 1);
        return match ($read[0] ?? '') {
            'p' => $values[(int) $text] ?? null,
            'n' => $values[$text] ?? $values[substr($text, 1)] ?? null,
            default => match (true) {
                str_ends_with($text, "'") => str_replace("''", "'", substr($text, strpos($text, "'") + 1, -1)),
                $text === '-' => '-' . $r->text($at + 1),
                default => $text,
            },
        };
    }
}
