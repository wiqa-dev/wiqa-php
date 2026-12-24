<?php

declare(strict_types=1);

// php tools/timing.php [part] [parts]: how long the slowest texts take. Every sign 200,000 characters long, in every kind of place.
require __DIR__ . '/../vendor/autoload.php';

use Wiqa\Blocked;
use Wiqa\Engine\Sql;
use Wiqa\Facts;
use Wiqa\Guard\SqlGuard;
use Wiqa\Visit;
use Wiqa\Wiqa;

const LONG = 200_000;
$signs = ["'", '"', '`', ';', '(', ')', '=', '<', '>', '|', '&', '+', '-', '*', '/', '#', '%', ',', '\\', ' ', 'a', '1', 'ع', '.', ':', '$', '?', '/*', '*/', '--', 'a,', '1,', '-1,',
    'or ', "''", '%(', "a'", '/**/', '/*!', '*/*', '.a', '1e', 'e\'', "\u{A0}", "\xFF", '%27', '&#39;', '=='];
[$part, $parts] = [(int) ($argv[1] ?? 0), (int) ($argv[2] ?? 1)];
$wiqa = new Wiqa(['mode' => 'block'], static fn (string $line) => null);
$timed = static function (callable $run): float {
    $start = hrtime(true);
    try {
        $run();
    } catch (Blocked) {
    } finally {
        Visit::running()?->leave();
    }
    return (hrtime(true) - $start) / 1e6;
};
$worst = [0.0, ''];
foreach ($signs as $number => $sign) {
    if ($number % $parts !== $part) {
        continue;
    }
    $text = str_repeat($sign, intdiv(LONG, strlen($sign)));
    $half = substr($text, 0, LONG >> 1);
    foreach (["SELECT * FROM t WHERE a='{}'", 'SELECT * FROM t WHERE a={}', 'SELECT 1 ORDER BY {}', 'SELECT 1 WHERE a IN ({})', 'SELECT 1 /*{}*/', 'SELECT ?, ?'] as $place) {
        foreach (['mysql', 'pgsql'] as $driver) {
            foreach ([[$text], [$half], ["$half;"], ["$sign;"], [$sign . $sign], [$text, $half, "$half'"]] as $which => $sent) {
                $sql = str_replace('{}', $text, $place);
                $ms = $timed(static function () use ($wiqa, $sent, $sql, $driver): void {
                    $wiqa->begin(static fn (): Facts => new Facts(query: $sent));
                    SqlGuard::check($sql, $driver);
                });
                $worst = max($worst, [$ms, json_encode($sign, JSON_INVALID_UTF8_SUBSTITUTE) . " in $place on $driver, texts $which"]);
            }
        }
    }
}
printf("slowest of the long texts: %.0f ms, %s\n", ...$worst);
if ($part === 0) {
    $rows = static fn (array $values, string $quote): string => 'INSERT INTO t VALUES ' . implode(',', array_map(static fn (string $v): string => "($quote$v$quote)", $values));
    $quoted = array_map(static fn (int $i): string => "it's; value $i", range(1, 20_000));
    $plain = array_map(static fn (int $i): string => "its; value $i", range(1, 20_000));
    $alike = array_map(static fn (int $i): string => str_repeat('a', 200 + $i % 400) . ";$i", range(1, 20_000));
    foreach ([
        '20,000 values, bound' => ['INSERT INTO t VALUES ' . implode(',', array_fill(0, 20_000, '(?)')), $quoted],
        '20,000 values, escaped' => [$rows(array_map(addslashes(...), $quoted), "'"), $quoted],
        '20,000 values, all in the statement' => [$rows($plain, "'"), $plain],
        '20,000 long values that start alike' => ['SELECT ' . str_repeat('a', LONG), $alike],
    ] as $name => [$sql, $values]) {
        printf("%s: %.0f ms\n", $name, $timed(static function () use ($wiqa, $values, $sql): void {
            $wiqa->begin(static fn (): Facts => new Facts(body: $values));
            SqlGuard::check($sql, 'mysql');
        }));
    }
}
printf("most memory: %d MB\n", memory_get_peak_usage(true) >> 20);
