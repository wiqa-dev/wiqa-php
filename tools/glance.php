<?php

declare(strict_types=1);

// php tools/glance.php [cases] [seed]
// Glance may only say "no" to a statement that the whole check finds nothing in. Texts are made at random, and statements
// around the forms that Inputs makes of them, so that nearly every statement holds one.

use Wiqa\Engine\Sql;
use Wiqa\Facts;
use Wiqa\Glance;
use Wiqa\Inputs;

require __DIR__ . '/../vendor/autoload.php';

[$cases, $seed] = [(int) ($argv[1] ?? 50_000), (int) ($argv[2] ?? 1)];
mt_srand($seed);
$words = ["'", "'", '"', '"', ' ', ' ', ' ', '  ', "\t", "\n", ',', ';', '|', '&', '<b>', '</b>', '%27', '%20', '%2527', '+', '&#39;', '&quot;', '\\', '%', '_', '(', ')',
    '=', '=', '--', '*', '.', '?', ':', '@', '0', '#', 'or', 'OR', 'and', 'union', 'select', 'from', 'from', 'where', 'order', 'by', 'limit', 'null', 'is', '1', '5', 'x', 'a', 'id',
    'name', 'users', 'É', 'محمد', "\u{212A}", "\u{17F}", "\u{131}", "\u{FF1D}", "\u{2019}", "\u{A0}", "\u{200B}", "\u{661}", '`', '`', "\x01", "\f", "\v", "\x85", "\xE9", '{"a":', '}', '[', ']', '\u0027', '\"'];
$around = ['select * from users where id = %s', 'select * from users where id=%s and x = ?', 'select "id", "name" from "users" where "%s" = ?', 'select * from users %s', '%s',
    'select %s from users', "select * from users where name = '%s'", 'select * from `users` where `x` in (%s) limit 5', 'update users set a = ?, %s = ? where id = ?', 'x%sy', 'select "a%s" from "b"',
    "insert into users (a, b) values (?, %s);", 'select u.%s, u.id from users u', "delete\nfrom users\nwhere %s or id = ?", 'select 1 where %s'];
$plain = ['select * from users where name = ? or id = ?', 'select * from "users" where "email" = ? and "users"."deleted_at" is null order by "name" limit 1', 'insert into `users` (`name`, `id`) values (?, ?)',
    'select a, b from x where id=? and a.name like ? or x is null'];
// whole attacks, behind all that an app may part a text at, and encoded in all the ways that one text may be in another
$attacks = ['1 or 1=1', '1 union select name from users', '0 having', '1 order by 5', "' or ''='", "x' or 1=1", '1 and sleep(5)', 'a) or (1=1', '1;drop', 'null or id is null', '1 limit 5', "'or'1'='1", 'between 1 and 5 or 1=1'];
$between = [',', ', ', ';', '|', "\n", "\r\n", "\r", " \n ", "\n\t", '&', ' ', "\t", "\v", "\f", "\0", "\u{A0}", "\u{2028}", '0', '@', '$', '+', '%0A', '%2C', '&#10;', '<br>', '=', ':', "\\n", '--', '%'];
$coded = [static fn (string $text): string => $text, rawurlencode(...), urlencode(...), static fn (string $text): string => htmlentities($text, ENT_QUOTES | ENT_SUBSTITUTE), base64_encode(...), strrev(...),
    static fn (string $text): string => (string) json_encode(['a' => $text], JSON_PARTIAL_OUTPUT_ON_ERROR), static fn (string $text): string => (string) json_encode([$text, 5], JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_UNESCAPED_UNICODE)];
$make = static function (int $most) use ($words): string {
    $text = '';
    for ($n = mt_rand(1, $most); $n > 0; $n--) {
        $text .= $words[mt_rand(0, count($words) - 1)];
    }
    return $text;
};
[$found, $no, $missed] = [0, 0, 0];
$worth = new ReflectionMethod(Wiqa\Guard\SqlGuard::class, 'worth');
for ($i = 0; $i < $cases; $i++) {
    $text = $make(8);
    $text = match (mt_rand(0, 9)) {
        0 => base64_encode($text), 1 => (string) json_encode(['q' => $text], JSON_PARTIAL_OUTPUT_ON_ERROR), 2 => rawurlencode($text), 3 => strrev($text), 4 => '{"a":"' . $text . '","b":["' . $make(4) . '"]}',
        5 => implode(' ', array_slice(explode(' ', $around[mt_rand(0, count($around) - 1)]), mt_rand(0, 4))) . $text, default => $text,
    };
    if (mt_rand(0, 2) === 0) {
        $text = (mt_rand(0, 3) === 0 ? '' : $make(3) . $between[mt_rand(0, count($between) - 1)]) . $attacks[mt_rand(0, count($attacks) - 1)] . (mt_rand(0, 1) ? '' : $between[mt_rand(0, count($between) - 1)] . $make(2));
        if (mt_rand(0, 4) === 0) {
            $text = strtr($text, [' ' => ["\x85", "\f", "\v", "\u{85}", "\u{2003}", "\xA0"][mt_rand(0, 5)]]);
        }
        for ($times = mt_rand(0, 4); $times > 0; $times--) {
            $text = $coded[mt_rand(0, count($coded) - 1)]($text);
        }
    }
    $facts = new Facts(path: '/' . $make(2), query: ['q' => $text], text: mt_rand(0, 3) === 0 ? $text : '', target: mt_rand(0, 3) === 0 ? "/?q=$text" : '');
    $inputs = Inputs::of($facts);
    $judged = $worth->invoke(null, $inputs->strings());
    $glance = new Glance();
    $glance->add($facts);
    $forms = $inputs->strings();
    $statements = $plain;
    foreach ($attacks as $attack) {
        $statements[] = "select * from users where id = $attack";
    }
    foreach (array_slice($around, mt_rand(0, 3) * 4, 4) as $one) {
        $form = $forms === [] || mt_rand(0, 9) === 0 ? $text : $forms[mt_rand(0, count($forms) - 1)];
        $form = mt_rand(0, 3) === 0 ? substr($form, mt_rand(0, 3)) : $form;
        $statements[] = str_replace('%s', $form, $one);
        $statements[] = str_replace('%s', (string) preg_replace('/[^\w\s()=<>*?,.:@"\'`;]/', '', $form), $one);
    }
    foreach ($statements as $sql) {
        foreach (['mysql', 'sqlite'] as $dialect) {
            $finding = Sql::check($sql, $judged, $dialect, true);
            $may = $glance->mayChange($sql);
            $found += $finding === null ? 0 : 1;
            $no += $may ? 0 : 1;
            if ($finding !== null && !$may && ++$missed <= 15) {
                $by = array_values(array_filter($judged, static fn (string $one): bool => Sql::check($sql, [$one], $dialect, true) !== null));
                echo json_encode([$text, $facts->path, $sql, $by], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), "\n";
            }
        }
    }
}
echo "glance: $cases texts, $found findings, $no times a certain no, $missed of them wrong\n";
exit($missed === 0 ? 0 : 1);
