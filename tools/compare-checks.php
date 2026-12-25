<?php

declare(strict_types=1);

// Holds the checks beside SQL injection side by side with the Rust engine on random texts.
// php tools/compare-checks.php <path to wiqa_engine.dll or libwiqa_engine.so> [cases] [seed] [check]
require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/Rust.php';

use Wiqa\Engine\Detect;
use Wiqa\Engine\Hosts;
use Wiqa\Engine\Path;
use Wiqa\Engine\Records;
use Wiqa\Engine\Shell;
use Wiqa\Engine\Template;
use Wiqa\Engine\Upload;
use Wiqa\Finding;

const COMMON = [' ', ' ', 'a', 'b', '1', '0', '.', '/', '\\', '-', '_', '"', "'", "\n", "\t", 'ع', "\u{A0}", "\u{85}", 'é', '😀', '%', '&', ';', ':', '=', '(', ')', '<', '>'];

function pick(array $from): mixed
{
    return $from[mt_rand(0, count($from) - 1)];
}

function text(array $words, int $most, int $least = 1): string
{
    for ($out = '', $n = mt_rand($least, $most); $n > 0; $n--) {
        $out .= pick(mt_rand(0, 4) === 0 ? COMMON : $words);
    }
    return $out;
}

function line(?Finding $finding): string
{
    return $finding === null ? '' : "$finding->kind\t$finding->location\t$finding->detail";
}

/** A piece of the text, wherever it starts. */
function piece(string $text): string
{
    return mb_substr($text, mt_rand(0, max(0, mb_strlen($text) - 1)), mt_rand(1, 12));
}

/** Each check answers with [what was asked, the answer of PHP, the answer of Rust]. */
$checks = [
    'regex' => static function (Rust $rust): array {
        $text = text(['(', '(', ')', ')', '+', '*', '{', '}', '2', ',', '|', 'a', '[a-z]', '\\w', '\\', '\\(', '\\)', '?', '+)', '*)', ')+', ')*', '){2,}'], 12);
        return [$text, Detect::regexRisk($text) ? '1' : '', $rust->call(7, [$text])];
    },
    'xss' => static function (Rust $rust): array {
        $text = text(['<', '<', '>', '/', 'script', 'SCRIPT', 'iframe', 'base', 'meta', 'metal', 'img', 'x', ' ', 'on', 'onerror', 'onload=', 'on1=', 'OnClick', '=', 'src=', 'href="',
            'javascript', 'javascript:', "java\nscript:", 'JavaScript:', 'vbscript:', 'alert(1)', 'data', 'data:', 'text/html', ':', '&lt;', '&#60;', '&#x3c', '&colon;', '%3C', '%3Cscript', '&#',
            'x&', '&amp;', '&nbsp;', "\r", "\n", "\x01", "\u{81}", "\u{2028}", "\u{212A}", '(', '"', "'", '`'], 10);
        return [$text, Detect::xssRisk($text) ? '1' : '', $rust->call(8, [$text])];
    },
    'shell' => static function (Rust $rust): array {
        $words = ['ping', ' -c ', '1 ', ';', '|', '||', '&&', '&', '`', '$', '$(', ')', '>', '<', "\n", "\r", "'", '"', "''", '\\', '\\"', "\\\n", '^', '^&', '%', '%PATH%', '% a%', '-o', ' -o ', '--upload-pack=x', '--',
            ' -- ', '-', '-a=', 'x', '.jpg', "\u{3000}", '-ع'];
        $user = text($words, 5);
        $users = [$user, text($words, 3)];
        $command = pick(['ping {}', "echo '{}'", 'echo "{}"', 'git {} x', 'x "a {} b" {}', "x 'a'{}'b'", '{}', 'cmd -- {}', 'x "{}']);
        $command = str_replace('{}', pick([$user, $user, escapeshellarg($user), addcslashes($user, '"\\$`'), strtr($user, ["'" => "'\\''"])]), $command) . (mt_rand(0, 2) ? '' : text($words, 5));
        $users[] = piece($command);
        $windows = mt_rand(0, 1) === 1;
        return [[$command, $users, $windows], line(Shell::check($command, $users, $windows)), $rust->call(2, [$command, $windows ? '1' : '0', ...$users])];
    },
    'arguments' => static function (Rust $rust): array {
        $words = ['-', '--', '-o', '--upload-pack', '=', 'x', 'file', '1', '.', "\n", 'ع', ' '];
        $users = [text($words, 4), text($words, 4)];
        $argv = ['git', text($words, 3), $users[0], pick(['--', 'x', $users[1]]), $users[1]];
        return [[$argv, $users], line(Shell::checkArguments($argv, $users)), $rust->call(3, [(string) count($argv), ...$argv, ...$users])];
    },
    'path' => static function (Rust $rust): array {
        $words = ['..', '..', '../', '..\\', '/', '/', '\\', 'etc', 'passwd', '.env', '.', './', 'C:', 'c:\\', 'C:/', '~', "\0", '%2e', '%2F', '%00', '....//', 'files', 'a', ' ', '%'];
        $user = text($words, 6);
        $base = pick(['/srv/files/', '/srv/', '', 'files/', 'C:\\data\\', 'C:/data/', '../up/', '/srv/files/pre-', './']);
        $path = mb_scrub($base . pick([$user, $user, rawurldecode($user), text($words, 5)]) . pick(['', '', '.jpg', '/x', '/../../y']), 'UTF-8');
        $users = [$user, text($words, 4), piece($path)];
        return [[$path, $users], line(Path::check($path, Path::suspects($users))), $rust->call(4, [$path, ...$users])];
    },
    'hosts' => static function (Rust $rust): array {
        $words = ['http://', 'https:', '//', '\\\\', '/', '@', ':', ':80', ':99999', '#', '?', '10.0.0.1', '127.1', '0x7f.1', '2130706433', '0177.0.0.1', '010.0.0.1', '::1', '[::1]', '[', ']', '::ffff:127.0.0.1',
            'fe80::1%25eth0', 'fe80::1%eth0', 'localhost', 'a.localhost', 'evil.com', 'Evil.COM.', 'db', '.', '。', '．', ' ', "\t", "\n", '"', '<', ',', 'user:pw', '%2e', '%31', '256', '0x', '0x100', '1.2.3', "\u{A0}",
            "\u{2003}", 'x', '08', '0008.8.8.8', '4294967296', "\x01", 'see '];
        $users = [text($words, 6), text($words, 4)];
        $php = array_map(strval(...), array_keys(Hosts::named($users)));
        $expected = explode("\n", $rust->call(5, $users));
        // here an IPv4 address inside an IPv6 one has one spelling, there it has two
        $one = static function (array $hosts): string {
            $hosts = array_filter(array_unique(array_map(static fn (string $host): string => Hosts::clean(mb_scrub($host)), $hosts)), static fn (string $host): bool => $host !== '');
            sort($hosts, SORT_STRING);
            return implode("\n", $hosts);
        };
        return [$users, $one($php), $one($expected)];
    },
    'inside' => static function (Rust $rust): array {
        $address = match (mt_rand(0, 3)) {
            0 => implode('.', [pick([10, 100, 127, 169, 172, 192, 198, 203, 224, 240, 255, 0, 8, mt_rand(0, 255)]), pick([0, 16, 31, 64, 127, 128, 168, 254, 18, 19, 20, 51, mt_rand(0, 255)]), mt_rand(0, 255), mt_rand(0, 255)]),
            1 => (string) inet_ntop(pick(["\xFC\0", "\xFD\0", "\xFE\x80", "\xFE\xBF", "\xFE\xC0", "\xFF\x02", "\x20\x01", "\0\0", "\0\x64", "\x01\0", random_bytes(2)]) . pick(["\0\0", "\xFF\x9B", "\x0D\xB8", random_bytes(2)]) . pick([str_repeat("\0", 12), random_bytes(12)])),
            2 => '::ffff:' . pick(['127.0.0.1', '8.8.8.8', '10.1.1.1', '169.254.169.254']),
            default => pick(['169.254.169.254', '100.100.100.200', 'fd00:ec2::254', '::1', '::', '0.0.0.0', 'fe80::1%eth0', '64:ff9b::7f00:1', '', 'x', '1.2.3', '01.2.3.4']),
        };
        return [$address, Hosts::inside($address) ?? '', $rust->call(6, [$address])];
    },
    'template' => static function (Rust $rust): array {
        $words = ['{{', '{{', '}}', '}}', '{%', '%}', '{', '}', '%', ' ', 'name', 'user.name', 'config', 'self', '_x', '__class__', '7*7', '|', 'upper', '(', ')', "'", 'a', '1', 'items.0', '-', 'if x', 'é', "\u{A0}"];
        $user = text($words, 6);
        $source = str_replace('{}', $user, pick(['Hello {}', '{{ {} }}', '{% if {} %}x{% endif %}', '{}{}', '{{ name }} {}', '{{ a(b) }}{}', '{{' . $user, '{}}}'])) . (mt_rand(0, 2) ? '' : text($words, 5));
        $users = [$user, piece($source), piece($source)];
        return [[$source, $users], line(Template::check($source, $users, 'jinja')), $rust->call(11, [$source, 'jinja', ...$users])];
    },
    'upload' => static function (Rust $rust): array {
        $words = ['<', '<', '>', '/', '?', '?>', '<?php', '<?php ', '<?=', '`id`', '$_GET', '$x', '(', '<script', '<script>', '<svg', '<svg xmlns="http://www.w3.org/2000/svg">', '<!--', '-->', '<b>', '<p ', '<html', '<!DOCTYPE', '<?xml',
            '<x:script', '<a', ' href=', ' href="', ' src=\'', '"', "'", 'javascript:', 'java&#115;cript:', '&#106;', '&#x6A', '&x;', '&amp;', '&colon;', ' onload', ' onload=', ' one=', ' onx = ', '=', ' xlink:href="', ' values="', 'a;', ';',
            ' attributeName="', 'on', 'href', '<!ENTITY ', ' SYSTEM ', ' x ', '&#60;', '&#x3c;', '%', "\xFF", "\xA0", "\xC3", 'MZ', "\x7fELF", "\0", '<%', '<jsp:', '<%=', '<circle r="1"/>', '-', ':', '<object-', '<embed.'];
        $content = pick(['', '', '<svg ', '<html><body ', "\xEF\xBB\xBF<svg>", ' ', '<!-- "', '<a title="<b"']) . text($words, 14, 0);
        if (mt_rand(0, 5) === 0) {
            $content = pick(["\xFF\xFE", '']) . implode('', array_map(static fn (string $c): string => "$c\0", str_split($content)));
        } elseif (mt_rand(0, 9) === 0) {
            $content = pick(["\xFE\xFF", '']) . implode('', array_map(static fn (string $c): string => "\0$c", str_split($content)));
        }
        $name = pick(['a.jpg', 'a.png', 'a.svg', 'a.svg', 'a.html', 'a.xml', 'a.pdf', 'a.txt', 'a.php', 'a.php.', "a.php\0.jpg", 'a.phtml', 'a.docx', 'a.bin', 'a', '.htaccess', 'x/web.config', 'a.mp4', 'A.JPG ']);
        $type = pick(['', '', 'image/png', 'image/svg+xml', 'text/html', 'application/octet-stream', 'text/plain']);
        $expected = $rust->upload($name, $type, str_split($content . ' ', mt_rand(1, 40)));
        $stream = fopen('php://memory', 'w+');
        fwrite($stream, $content . ' ');
        rewind($stream);
        $answer = Upload::check($name, $type, $stream) ?? '';
        // in a file that is an image and a script by turns, what is named depends on which stands first
        return [[$name, $type, $content], $answer === '' ? '' : 'x', $expected === '' ? '' : 'x'];
    },
    'records' => static function (Rust $rust): array {
        $table = pick(['orders', 'orders', 'orders o', '"orders"', 'shop.orders AS o', 'items i', 'orders o JOIN items i ON o.id = i.order_id', 'items i LEFT JOIN orders o ON o.id = i.order_id AND o.owner_id = ?', 'items JOIN orders USING (order_id)',
            '(SELECT * FROM orders) t', '(SELECT id AS n, owner_id FROM orders WHERE id = ?) t', '(SELECT o.id FROM orders o UNION SELECT o.id FROM orders o) o', 'items i RIGHT JOIN orders o ON i.x = 3', 'orders, items',
            'orders o CROSS JOIN (SELECT * FROM members WHERE owner_id = ?) m', 'orders(1)', 'w', 'w o']);
        $column = static fn (): string => pick(['id', 'o.id', 'orders.id', 't.id', 't.n', 'i.order_id', 'owner_id', 'o.owner_id', '"id"', 'CAST(id AS text)', 'id::text', 'id::varchar(20)', 'uuid', 'x']);
        $value = static fn (): string => pick(['?', '?', '$1', '$2', ':id', '5', "'a'", "'it''s'", '%s', 'CAST(? AS signed)', 'CAST($1::text AS integer)', '$1::int', 'x', 'f(1)', '?::int', "'a\\b'"]);
        $condition = static fn (): string => pick([$column() . ' = ' . $value(), $column() . ' = ' . $value(), $value() . ' = ' . $column(), $column() . ' IN (' . $value() . ', ' . $value() . ')', $column() . ' BETWEEN ' . $value() . ' AND ' . $value(),
            $column() . ' = ' . $column(), $column() . ' = ANY(' . $value() . ')', $column() . ' > ' . $value(), 'x IS NULL', $column() . ' IN (SELECT id FROM orders WHERE id = 3)', 'NOT ' . $column() . ' = 1']);
        $where = $condition();
        for ($n = mt_rand(0, 3); $n > 0; $n--) {
            $where = mt_rand(0, 2) ? $where . pick([' AND ', ' AND ', ' OR ', ' XOR ', ' and ']) . $condition() : "($where)";
        }
        $sql = pick(["SELECT * FROM $table WHERE $where", "SELECT id, owner_id FROM $table WHERE $where ORDER BY id", "UPDATE $table SET a = ?, b = 2 WHERE $where", 'DELETE' . " FROM $table WHERE $where RETURNING id",
            "WITH w AS (SELECT * FROM orders WHERE $where) SELECT * FROM $table WHERE " . $condition(), "INSERT INTO x SELECT * FROM $table WHERE $where", "SELECT a FROM (SELECT * FROM $table WHERE $where) q WHERE " . $condition(),
            "SELECT o.* FROM $table WHERE $where UNION ALL SELECT o.* FROM $table WHERE " . $condition(), "SELECT * FROM $table", "DELETE o FROM $table WHERE $where", "SELECT * FROM $table WHERE $where; SELECT 1", "SELECT * FROM $table WHERE $where;",
            "SELECT (SELECT x FROM $table WHERE $where) FROM y", "SELECT /*! $where */ 1 FROM $table WHERE $where", "WITH orders AS (SELECT 1) SELECT * FROM orders WHERE $where", "WITH RECURSIVE w AS (SELECT * FROM orders WHERE $where UNION SELECT * FROM w) SELECT * FROM w o WHERE " . $condition()]);
        if (mt_rand(0, 4) === 0) {
            $words = explode(' ', $sql);
            array_splice($words, mt_rand(0, count($words)), mt_rand(0, 2), pick(['(', ')', 'and', ',', 'on', 'left', "'", '"', 'as', '--', '=']));
            $sql = implode(' ', $words);
        }
        $dialect = pick(['mysql', 'postgresql', 'sqlite', '']);
        $lines = [];
        foreach (Records::of($sql, $dialect, 'orders') as $record) {
            $mentioned = array_unique(explode(',', implode(',', $record->mentioned))); // a name can hold a comma
            sort($mentioned);
            $own = [$record->verb, $record->table, implode(',', $mentioned), $record->selected];
            foreach ($record->conditions as [$on, $values, $either]) {
                $own[] = implode("\t", [$on->name . ($on->cast === '' && !$either ? '' : "\x1f$on->cast") . ($either ? "\x1for" : ''), ...$values]);
            }
            $lines[] = implode("\n", array_map(static fn (string $l): string => strtr($l, "\n\r\x1e", '   '), $own));
        }
        $expected = $rust->call(10, [$sql, $dialect, 'orders']);
        $expected = implode("\x1e", array_map(static function (string $record): string {
            $own = explode("\n", $record);
            $mentioned = array_unique(explode(',', $own[2] ?? ''));
            sort($mentioned);
            $own[2] = implode(',', $mentioned);
            return implode("\n", $own);
        }, $expected === '' ? [] : explode("\x1e", $expected)));
        return [[$sql, $dialect], implode("\x1e", $lines), $expected];
    },
];

mb_substitute_character(0xFFFD);
[, $library] = $argv;
$cases = (int) ($argv[2] ?? 20_000);
$seed = (int) ($argv[3] ?? random_int(1, 1 << 30));
$rust = new Rust($library);
$all = 0;
foreach (isset($argv[4]) ? [$argv[4] => $checks[$argv[4]]] : $checks as $name => $check) {
    mt_srand($seed);
    [$found, $different] = [0, 0];
    for ($case = 0; $case < $cases; $case++) {
        [$asked, $php, $expected] = $check($rust);
        $found += $expected === '' ? 0 : 1;
        if ($php !== $expected && ++$different <= 5) {
            echo json_encode([$name => $asked, 'rust' => $expected, 'php' => $php], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES), "\n";
        }
    }
    printf("%s: seed %d, %d cases, %d with a finding, %d different\n", $name, $seed, $cases, $found, $different);
    $all += $different;
}
exit($all === 0 ? 0 : 1);
