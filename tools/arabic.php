<?php

declare(strict_types=1);

// php tools/arabic.php <file with one text per line>...: ordinary texts, saved and searched for by an app written well. None may be stopped.
require __DIR__ . '/../vendor/autoload.php';

use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Guard\SqlGuard;
use Wiqa\Wiqa;

$wiqa = new Wiqa(['mode' => 'block'], static fn (string $line) => null);
$seen = [];
$stopped = 0;
$start = hrtime(true);
foreach (array_slice($argv, 1) as $file) {
    foreach (file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $text) {
        $seen[$text] = true;
    }
}
foreach ($seen as $text => $_) {
    $text = (string) $text;
    $visit = $wiqa->begin(static fn (): Facts => new Facts('POST', '/note', ['q' => $text], ['body' => $text, 'title' => mb_substr($text, 0, 20)]));
    $doubled = str_replace("'", "''", $text);
    $statements = [
        ['insert into "notes" ("body", "title", "updated_at") values (?, ?, ?)', 'pgsql'],
        ['select * from "notes" where "body" like ? and "notes"."deleted_at" is null order by "id" desc limit 10 offset 0', 'sqlite'],
        ['select count(*) as aggregate from `notes` where `body` = ? and `status` <> \'draft\'', 'mysql'],
        ["SELECT * FROM notes WHERE body = '$doubled'", 'pgsql'],
        ["SELECT * FROM notes WHERE body LIKE '%$doubled%' OR title = '$doubled'", 'sqlite'],
        ["INSERT INTO notes (body) VALUES ('" . addcslashes($text, "\\'\"\0\n\r\x1a") . "')", 'mysql'],
    ];
    foreach ($statements as [$sql, $driver]) {
        try {
            SqlGuard::check($sql, $driver);
        } catch (Blocked) {
            $stopped++;
            if ($stopped <= 20) {
                echo "$driver: $text\n";
            }
        }
    }
    $visit->leave();
}
printf("%d texts, %d statements each, %d stopped, %.1f s\n", count($seen), count($statements ?? []), $stopped, (hrtime(true) - $start) / 1e9);
exit($stopped === 0 ? 0 : 1);
