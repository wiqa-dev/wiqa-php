<?php

declare(strict_types=1);

// Holds the PHP engine and the Rust one side by side on random statements.
// php tools/compare.php <path to wiqa_engine.dll or libwiqa_engine.so> [cases] [seed]          random statements
// php tools/compare.php <library> characters [part] [parts]                                     every character of Unicode
// php tools/compare.php <library> many [cases] [seed]                                           thousands of values at once
require __DIR__ . '/../vendor/autoload.php';

use Wiqa\Engine\Sql;

final class Rust
{
    private \FFI $ffi;

    public function __construct(string $library)
    {
        $this->ffi = \FFI::cdef('uint8_t *wiqa_alloc(uint32_t); void wiqa_free(uint8_t *, uint32_t);
            uint8_t *wiqa_call_native(uint32_t, const uint8_t *, uint32_t, uint32_t *);', $library);
    }

    /** @param list<string> $args */
    public function call(int $op, array $args): string
    {
        $bytes = implode('', array_map(fn (string $arg): string => pack('V', strlen($arg)) . $arg, $args));
        $in = $this->ffi->wiqa_alloc(strlen($bytes));
        \FFI::memcpy($in, $bytes, strlen($bytes));
        $length = $this->ffi->new('uint32_t');
        $out = $this->ffi->wiqa_call_native($op, $in, strlen($bytes), \FFI::addr($length));
        $answer = \FFI::string($out, $length->cdata);
        $this->ffi->wiqa_free($in, strlen($bytes));
        $this->ffi->wiqa_free($out, $length->cdata);
        return $answer;
    }
}

const WORDS = ["'", '"', '`', ' ', ' ', ' ', 'a', '1', ',', ', ', '--', '-- ', '/*', '*/', '*/*', '/*!', '/*!50000', '/*M!', '#', '\\', '(', ')', '=', ';', '-5', 'name',
    'ع', '٣', "\u{A0}", "\u{85}", '½', 'é', '😀', "\n", '%s', '%(a)s', '%', '?', ':a', '::', '$1', '$', '1.5', '1e5', '2e-3', '.', '-', '+', '<', '>', '|', '&', "N'", "E'", 'n', 'E',
    ' IN (', ' ORDER BY ', ' GROUP BY ', 'SELECT ', 'DISTINCT ', ' FROM ', ' WHERE ', ' OR ', ' AND ', ' LIMIT ', ' BETWEEN ', ' INSERT ', ' INTO ', ' asc', ' desc',
    ' UNION ', ' sleep(', 'null', 'or', '1=1', "''", '""', "\x01", "\u{212A}", 'benchmar', 'x_1', '[', ']', '$$'];
// what the rules on lists and negative numbers look at
const CLAUSES = ['insert', 'INTO', 'replace', 'SELECT', 'select', 'distinct', 'in', 'IN', '(', '(', ')', 'order', 'group', 'by', 'by', ',', ',', ',', ',', 'a', 'b', 'a', '1', '2',
    '-5', '-5', '-', 'asc', 'DESC', '.', 'a.b', 'where', '=', '<', '>', 'and', 'limit', 'between', 'interval', '/* */', '`q`', '"q"', '?', 'from', 'set', 'values', 'as', 'null', '*', 'case', 'x', "'s'"];
const TEMPLATES = ["SELECT * FROM t WHERE a = '{}'", 'SELECT * FROM t WHERE a = {}', 'SELECT * FROM t WHERE a = "{}" AND b = \'x\'', 'SELECT * FROM t WHERE id IN ({})',
    'SELECT {} FROM t', 'SELECT * FROM t ORDER BY {} LIMIT 5', 'SELECT * FROM `{}`', "INSERT INTO t (a, b) VALUES ('{}', {})", 'SELECT 1 /* {} */', "SELECT 1 -- {}\n, 2",
    "UPDATE t SET a = '{}' WHERE id = {}", "SELECT * FROM t WHERE a = E'{}' AND b = N'{}'", 'SELECT * FROM t WHERE a > {} AND b BETWEEN {} AND 5'];
const FRAMES = ['SELECT {} FROM t', 'insert into t select {}', 'replace t select distinct {}', 'SELECT 1 ORDER BY {}', 'SELECT 1 ORDER BY 1, {} limit 2', 'SELECT 1 group by {}', 'a in ({})',
    'a IN (1, {})', 'a in (select {})', 'SELECT t{} x', 'a = {}', 'f({})', 'a in ({}, 2)', 'SELECT 1 /**/ ORDER BY x{}', 'a between {} and 2', 'where ( /* */ {}', 'x {}', 'limit {}', 'SELECT /*!50000 2*/*{} FROM t -- */', 'SELECT /*M!{}*/*{} -- */', '/*!{} */ a in ({})', 'SELECT /*!50000 {}*/'];
const ITEMS = ['a', '1', '-1', '2', 'a.b', 't.a desc', 'b ASC', '-a', '1.5', 'null', "'s'", '`q`', 'x y', '.', '', '- 2', '1 .a', 'a .b', '"q".a', '*'];
const DIALECTS = ['mysql', 'mariadb', 'postgresql', 'sqlite', 'mssql', 'oracle', ''];

function pick(array $from): string
{
    return $from[mt_rand(0, count($from) - 1)];
}

function text(int $most): string
{
    for ($out = '', $n = mt_rand(1, $most); $n > 0; $n--) {
        $out .= pick(WORDS);
    }
    return $out;
}

/** Is each character a letter, a number, a blank and a control character for both? */
function characters(Rust $rust, int $part, int $parts): int
{
    $different = 0;
    for ($code = $part; $code <= 0x10FFFF; $code += $parts) {
        if ($code >= 0xD800 && $code <= 0xDFFF) {
            continue;
        }
        $c = mb_chr($code, 'UTF-8');
        foreach ([["SELECT x{$c}or", "x{$c}or"], ["SELECT 1 WHERE a = -$c", "-$c"], ["SELECT 1 WHERE a ={$c}-5", '-5'], ["SELECT 5--{$c}1 OR 2", '1 OR 2']] as [$sql, $user]) {
            if ((Sql::check($sql, [$user], 'mysql') === null) !== ($rust->call(1, [$sql, 'mysql', $user]) === '')) {
                printf("U+%04X in %s\n", $code, json_encode($sql));
                $different++;
            }
        }
    }
    printf("characters, part %d of %d: %d different\n", $part, $parts, $different);
    return $different;
}

/** Rows of values, most of them quoted as they should be. Which value is named may differ here, a finding or none may not. */
function many(Rust $rust, int $cases): int
{
    [$found, $different] = [0, 0];
    for ($case = 0; $case < $cases; $case++) {
        [$users, $rows] = [[], []];
        $dialect = pick(DIALECTS);
        $longest = mt_rand(1, 6);
        for ($n = mt_rand(1500, 3000); $n > 0; $n--) {
            $users[] = $user = 'k' . text($longest) . mt_rand(0, 99);
            $rows[] = "'z" . strtr($user, ["'" => "''", '\\' => '\\\\']) . "z'";
        }
        if (mt_rand(0, 1) === 0) {
            $rows[mt_rand(0, count($rows) - 1)] = $users[mt_rand(0, count($users) - 1)];
        }
        $sql = 'INSERT INTO t VALUES (' . implode('), (', $rows) . ')';
        $expected = $rust->call(1, [$sql, $dialect, ...$users]) !== '';
        $found += $expected ? 1 : 0;
        if ((Sql::check($sql, $users, $dialect) !== null) !== $expected) {
            $different++;
        }
    }
    printf("many: %d cases, %d with a finding, %d different\n", $cases, $found, $different);
    return $different;
}

[, $library] = $argv;
if (($argv[2] ?? '') === 'characters') {
    exit(characters(new Rust($library), (int) ($argv[3] ?? 0), (int) ($argv[4] ?? 1)) === 0 ? 0 : 1);
}
if (($argv[2] ?? '') === 'many') {
    mt_srand((int) ($argv[4] ?? 1));
    exit(many(new Rust($library), (int) ($argv[3] ?? 100)) === 0 ? 0 : 1);
}
$cases = (int) ($argv[2] ?? 100_000);
$seed = (int) ($argv[3] ?? random_int(1, 1 << 30));
mt_srand($seed);
$rust = new Rust($library);
[$found, $different] = [0, 0];
for ($case = 0; $case < $cases; $case++) {
    $users = [];
    for ($n = mt_rand(1, 3); $n > 0; $n--) {
        $users[] = text(6);
    }
    $sql = mt_rand(0, 2) === 0 ? text(30) : str_replace('{}', $users[0], pick(TEMPLATES)) . (mt_rand(0, 3) === 0 ? text(8) : '');
    for ($n = mt_rand(0, 3); $n > 0; $n--) {
        $from = mt_rand(0, mb_strlen($sql) - 1); // a piece of the statement itself, wherever it starts
        $users[] = mb_substr($sql, $from, mt_rand(1, mt_rand(0, 1) ? 4 : 20));
    }
    if (mt_rand(0, 2) === 0) {
        [$parts, $users] = [[], []];
        for ($n = mt_rand(3, 16); $n > 0; $n--) {
            $parts[] = pick(CLAUSES) . (mt_rand(0, 3) === 0 ? '' : ' ');
        }
        $sql = implode('', $parts);
        for ($n = mt_rand(1, 2); $n > 0; $n--) {
            $users[] = trim(implode('', array_slice($parts, mt_rand(0, count($parts) - 1), mt_rand(1, 6))));
        }
    }
    if (mt_rand(0, 3) === 0) {
        for ($items = [], $n = mt_rand(1, 4); $n > 0; $n--) {
            $items[] = pick(ITEMS);
        }
        $users = [implode(pick([',', ', ', ' , ', ',,']), $items)];
        $sql = str_replace('{}', $users[0], pick(FRAMES));
    }
    shuffle($users);
    $dialect = pick(DIALECTS);
    $answer = Sql::check($sql, $users, $dialect);
    $php = $answer === null ? '' : "{$answer->kind}\t{$answer->location}\t{$answer->detail}";
    $expected = $rust->call(1, [$sql, $dialect, ...$users]);
    $found += $expected === '' ? 0 : 1;
    if ($php !== $expected && ++$different <= 10) {
        echo json_encode(['sql' => $sql, 'dialect' => $dialect, 'users' => $users, 'rust' => $expected, 'php' => $php], JSON_UNESCAPED_UNICODE), "\n";
    }
}
printf("seed %d: %d cases, %d with a finding, %d different\n", $seed, $cases, $found, $different);
exit($different === 0 ? 0 : 1);
