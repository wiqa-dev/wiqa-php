<?php

declare(strict_types=1);

/*
 * Writes lib/together.php: the classes that every request needs, in one file. PHP opens each file again in every request, and
 * one is opened sooner than thirty. Run it after a change in src: php tools/together.php (TogetherTest says when it is due).
 */

// the classes that stand on PDO: PHP can be built without it
const WITH_PDO = ['Pdo/Guarded', 'Pdo/Pdo', 'Pdo/Link', 'Pdo/Statement', 'Pdo/Question'];

const NEEDED = [
    'Options', 'Door/HtmlFields', 'Paths', 'LoggedPath', 'State/Store', 'State/Counts', 'Native/Watch', 'Native/Calls', 'Plain/Page',
    'Visit', 'Facts', 'ReadBack', 'Owner', 'Door/Door', 'Door/CrossSite', 'Door/Scan', 'Engine/Detect', ...WITH_PDO,
    'Guard/DatabaseGuard', 'Guard/SqlGuard', 'Sent', 'Glance', 'Spelling', 'Guard/MassGuard', 'Guard/OwnerGuard', 'Reply/Reply', 'Reply/ReplyCheck', 'Door/Login', 'Reply/Redirect',
];

/** A class of src as it stands there, unless the app has it already. */
function part(string $name): string
{
    $source = str_replace("\r\n", "\n", (string) file_get_contents(__DIR__ . "/../src/$name.php"));
    if (preg_match('/^<\?php\n\ndeclare\(strict_types=1\);\n\n(namespace [^;]+;\n(?:\nuse [^{]+?;\n)?)\n(.*)$/sD', $source, $found) !== 1) {
        throw new RuntimeException("$name.php does not begin like the others");
    }
    $folder = "'src" . (str_contains($name, '/') ? "' . \DIRECTORY_SEPARATOR . '" . dirname($name) : '') . "'";
    $found[2] = str_replace('__DIR__', "\dirname(__DIR__) . \DIRECTORY_SEPARATOR . $folder", $found[2]);
    $exists = str_contains($found[2], "\ntrait ") ? 'trait_exists' : 'class_exists';
    $needs = in_array($name, WITH_PDO, true) ? "\\class_exists('PDO', false) && " : '';
    return "\n$found[1]\nif ({$needs}!\\$exists('Wiqa\\" . str_replace('/', '\\', $name) . "', false)) {\n" . rtrim($found[2]) . "\n}\n";
}

$made = "<?php\n\ndeclare(strict_types=1);\n\n// Made by tools/together.php from the files in src. Change those.\n"
    . implode('', array_map(part(...), NEEDED));
$file = __DIR__ . '/../lib/together.php';
if (($argv[1] ?? '') === '--check') {
    exit(str_replace("\r\n", "\n", (string) @file_get_contents($file)) === $made ? 0 : 1);
}
is_dir(dirname($file)) || mkdir(dirname($file));
file_put_contents($file, $made);
