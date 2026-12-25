<?php

declare(strict_types=1);

// php -d ffi.enable=1 tools/compare-forms.php <engine library> [cases] [seed]
// Everything the engine says an app may make of a text has to be among the texts Wiqa looks for.

use Wiqa\Engine\Sql;
use Wiqa\Facts;
use Wiqa\Inputs;
use Wiqa\Rewritten;

require __DIR__ . '/../vendor/autoload.php';
require __DIR__ . '/Rust.php';

mb_substitute_character(0xFFFD);
const OP_FORMS = 12;
$words = ["'", "'", '"', ' ', ' ', '  ', "\t", "\n", ',', ';', '|', '&', '<b>', '</b>', '%27', '%2527', '+', '&#39;', '&amp;', '\\', '%', '_', '(', ')', '=', '--',
    '/*', '#', 'or', 'and', 'union', 'select', 'sleep(', '1', '5', 'x', 'name', 'red', 'É', 'محمد', 'order by', 'between', '$(', '`', 'case when 1 then'];
mt_srand((int) ($argv[3] ?? 1));
$rust = new Rust($argv[1]);
[$cases, $made, $missing] = [(int) ($argv[2] ?? 50_000), 0, 0];
for ($i = 0; $i < $cases; $i++) {
    $text = '';
    for ($n = mt_rand(1, 9); $n > 0; $n--) {
        $text .= $words[mt_rand(0, count($words) - 1)];
    }
    $ours = [];
    foreach (Inputs::of(new Facts(query: ['q' => $text]))->forShell() as $form) {
        $ours[strtolower(trim(mb_scrub($form, 'UTF-8')))] = true;
    }
    foreach (['sql', 'shell'] as $kind) {
        $answer = $rust->call(OP_FORMS, ['100000', $kind, $text]);
        $forms = $answer === '' ? [] : json_decode($answer, true) ?? throw new RuntimeException(json_last_error_msg() . ": $answer");
        foreach ($forms as $form) {
            $made++;
            // no attack: 'a b' with another sign between its words, keywords alone, a keyword with one quote
            $asSpaced = preg_replace('/[-+%\s]+/', ' ', $form);
            if (!isset($ours[trim($form)]) && ($kind === 'sql' ? Sql::meaningful($asSpaced) && Rewritten::injects($asSpaced) && !preg_match('/^[\'"`]?[a-z]+[\'"`]?$/', $asSpaced) : Rewritten::runs($asSpaced)) && ++$missing <= 15) {
                echo json_encode([$kind, $text, $form], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), "\n";
            }
        }
    }
}
echo "forms: $cases texts, $made forms, $missing missing\n";
exit($missing === 0 ? 0 : 1);
