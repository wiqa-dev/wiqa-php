#!/bin/sh
# Installs this package in an empty Laravel app, as "composer require" does, and asks the app over HTTP: an attack has to work
# in monitor mode and end in block mode, and an ordinary visit has to pass in both.
# PHP_BIN and COMPOSER_BIN may name other programs than php and composer.
set -eu

package=$(cd "$(dirname "$0")/../.." && pwd)
php=${PHP_BIN:-php}
composer=${COMPOSER_BIN:-composer}
port=${PORT:-18765}
work=$(mktemp -d)
server=
trap 'test -z "$server" || kill $server 2>/dev/null; rm -rf "$work"' EXIT
command -v cygpath >/dev/null && package=$(cygpath -m "$package")

# what a release holds (of what is staged), and nothing else
mkdir "$work/package"
(cd "$package" && git archive "$(git write-tree)") | tar -x -C "$work/package"
test ! -e "$work/package/tests" || { echo "the tests are in the release"; exit 1; }

$composer create-project laravel/laravel "$work/app" --no-interaction --no-progress --quiet
cd "$work/app"
$composer config repositories.wiqa '{"type": "path", "url": "../package", "options": {"symlink": false}}'
$composer require "wiqa/wiqa:*@dev" --no-interaction --no-progress --quiet

cat > routes/web.php <<'PHP'
<?php

use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

Route::get('/notes', function () {
    DB::statement('create table if not exists notes (note text)');
    DB::table('notes')->delete();
    DB::table('notes')->insert(['note' => 'SECRET']);
    return DB::select("select note from notes where note = '" . request('q') . "'");
});
PHP

ask() { # mode, value, status, text in the answer
    got=$(curl -s -G -w ' %{http_code}' --data-urlencode "q=$2" "http://127.0.0.1:$port/notes")
    case "$got" in
        *"$4"*" $3") echo "ok: $1, $2 -> $3" ;;
        *) echo "wrong: $1, $2 -> $got"; tail -n 20 storage/logs/laravel.log; exit 1 ;;
    esac
}

for mode in monitor block; do
    WIQA_MODE=$mode DB_CONNECTION=sqlite SESSION_DRIVER=array CACHE_STORE=array $php -S "127.0.0.1:$port" -t public public/index.php >/dev/null 2>&1 &
    server=$!
    sleep 3
    ask $mode "tea, coffee or milk" 200 "[]"
    if test $mode = monitor; then
        ask $mode "x' or 1=1 -- " 200 SECRET
        grep -q "wiqa monitor sql-injection" storage/logs/laravel.log
    else
        ask $mode "x' or 1=1 -- " 403 blocked_by_wiqa
    fi
    kill $server
    server=
    sleep 1
done
$php vendor/bin/wiqa report --help >/dev/null
echo "installed and working"
