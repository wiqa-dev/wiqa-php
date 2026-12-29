<?php

declare(strict_types=1);

// a page without a framework, for PlainTest. Run by "php -S" with the mode in WIQA_MODE.

use Wiqa\Pdo\Pdo;
use Wiqa\Wiqa;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

$path = explode('?', $_SERVER['REQUEST_URI'], 2)[0];
if ($path === '/to') { // another site, which sends its visitor on
    header('Location: ' . $_GET['url'], true, (int) $_GET['status']);
    return;
}
if ($path === '/sent') {
    echo json_encode([$_SERVER['REQUEST_METHOD'], getallheaders(), file_get_contents('php://input')]);
    return;
}

if ($path === '/own-handler') {
    set_exception_handler(static function (Throwable $error): void {
        echo 'handled ', $error->getMessage();
    });
}
ini_set('memory_limit', '64M');
Wiqa::protect(['mode' => getenv('WIQA_MODE'), 'stateDir' => getenv('WIQA_STATE'), 'banAfter' => 0], static fn (string $line): bool => true);
$notes = static function (string $note): string {
    $pdo = new Pdo('sqlite::memory:');
    $pdo->exec('create table notes (note text)');
    $pdo->exec("insert into notes values ('mine')");
    return json_encode($pdo->query("select note from notes where note = '$note'")->fetchAll(PDO::FETCH_COLUMN));
};
switch ($path) {
    case '/raw':
        echo 'before ', $notes($_REQUEST['q']);
        break;
    case '/loaded':
        echo ini_get('opcache.enable') ?: 'off', ' ', basename((new ReflectionClass(\Wiqa\Visit::class))->getFileName());
        break;
    case '/caught':
        try {
            echo $notes($_GET['q']);
        } catch (Throwable) {
            echo 'sorry';
        }
        break;
    case '/clean':
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        echo $notes($_GET['q']);
        break;
    case '/clean-go':
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        header('Location: ' . $_GET['q']);
        break;
    case '/line-go':
        header('HTTP/1.1 302 Found', true, 302);
        header('Location: ' . $_GET['q'], true, 302);
        break;
    case '/flushed-go':
        ob_flush();
        ob_end_flush();
        header('Location: ' . $_GET['q']);
        break;
    case '/clean-caught':
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        try {
            echo $notes($_GET['q']);
        } catch (Throwable) {
            echo 'sorry';
        }
        break;
    case '/clean-late':
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        echo str_repeat('sent ', 10_000);
        flush();
        try {
            echo $notes($_GET['q']);
        } catch (Throwable) {
            echo 'sorry';
        }
        break;
    case '/restart':
        ob_get_level() > 0 || ob_start(); // nothing is held in monitor mode
        echo 'thrown away';
        ob_clean();
        echo 'kept';
        break;
    case '/exit':
        header('X-Mine: 1');
        http_response_code(201);
        echo 'half';
        exit;
    case '/own-handler':
    case '/throw':
        throw new RuntimeException('my own error');
    case '/download':
        header('Content-Type: application/zip');
        header('Content-Disposition: attachment; filename="big.zip"');
        while (ob_get_level() > 0) {
            ob_end_clean();
        }
        readfile($_GET['q']);
        break;
    case '/readfile':
        readfile($_GET['q']);
        break;
    case '/live':
        header('Content-Type: text/event-stream');
        for ($i = 0; $i < 2; $i++) {
            echo "data: $i\n\n";
            flush();
            usleep(600_000);
        }
        break;
    case '/long':
        for ($i = 0; $i < 300; $i++) {
            echo str_repeat('x', 10_000);
        }
        break;
    case '/go':
        header('Location: ' . $_GET['q']);
        break;
    case '/mysqli':
        Wiqa::sql("select 1 from notes where note = '{$_GET['q']}'");
        echo 'ran';
        break;
    default:
        echo 'ok';
}
