#!/usr/bin/env bash
# Where the time of one order goes in PHP-FPM: samples of 4000 requests, by function.
set -euo pipefail
NEW=$(cd "$1" && pwd); APP=$(cd "$(dirname "$0")" && pwd)/app.php; W=$(mktemp -d); mkdir "$W/lib" "$W/state"; cp -r "$NEW/src" "$NEW/composer.json" "$W/lib/"
composer install --working-dir="$W/lib" --no-dev --no-interaction --no-progress -o
python3 -c "
import sqlite3
d=sqlite3.connect('$W/shop.db');d.executescript('CREATE TABLE p (id INTEGER PRIMARY KEY,name TEXT,note TEXT); CREATE INDEX n ON p(name);')
d.executemany('INSERT INTO p (name,note) VALUES (?,?)',[(f'منتج رقم {i}','وصف المنتج، مقاس \'كبير\' ولون أزرق '*3) for i in range(500)]);d.commit()"
cat > "$W/pre.php" <<'P'
<?php
$GLOBALS['__p'] = new ExcimerProfiler; $GLOBALS['__p']->setPeriod(0.0001); $GLOBALS['__p']->setEventType(EXCIMER_REAL); $GLOBALS['__p']->start();
register_shutdown_function(static fn () => register_shutdown_function(static fn () => register_shutdown_function(static function () { $GLOBALS['__p']->stop(); file_put_contents(getenv('OUT'), $GLOBALS['__p']->getLog()->formatCollapsed(), FILE_APPEND); })));
P
cat > "$W/f.conf" <<P
[global]
error_log = $W/f.log
daemonize = no
[w]
listen = $W/f.sock
pm = static
pm.max_children = 1
clear_env = no
php_admin_value[opcache.validate_timestamps] = 0
php_admin_value[auto_prepend_file] = $W/pre.php
P
MODE=new STATE=$W/state WIQA_AUTOLOAD=$W/lib/vendor/autoload.php DB=$W/shop.db OUT=$W/out.txt php-fpm8.3 -F -y "$W/f.conf" & P=$!
cat > "$W/n.conf" <<P
daemon off; pid $W/n.pid; error_log $W/n.log;
events {}
http { access_log off; client_body_temp_path $W; fastcgi_temp_path $W; proxy_temp_path $W; uwsgi_temp_path $W; scgi_temp_path $W;
server { listen 127.0.0.1:18080; location / { include /etc/nginx/fastcgi_params; fastcgi_param SCRIPT_FILENAME $APP; fastcgi_pass unix:$W/f.sock; } } }
P
nginx -c "$W/n.conf" & N=$!
sleep 2
cat > "$W/b.json" <<'P'
{"name":"منتج رقم 7","phone":"0100","address":"شارع التحرير، الدور 3","note":"من فضلك 'بسرعة'","items":[{"id":3,"qty":2},{"id":9,"qty":1}]}
P
for what in 'order?n=5' page; do
  curl -s -H 'content-type: application/json' --data-binary @"$W/b.json" "http://127.0.0.1:18080/$what"; echo
  oha --no-tui -n 300 -c 1 -m POST -H 'content-type: application/json' -D "$W/b.json" "http://127.0.0.1:18080/$what" > /dev/null; : > "$W/out.txt"
  oha --no-tui -n 4000 -c 1 -m POST -H 'content-type: application/json' -D "$W/b.json" "http://127.0.0.1:18080/$what" | grep -E 'Average|50.00%|Success' || true
  python3 - "$W/out.txt" "$what" <<'P'
import sys,collections
own=collections.Counter();inc=collections.Counter();n=0
for l in open(sys.argv[1],errors='replace'):
    s,c=l.rsplit(' ',1);c=int(c);f=s.split(';');n+=c;own[f[-1]]+=c
    for x in set(f):inc[x]+=c
print(f'== {sys.argv[2]}: {n/4000/10:.3f} ms a request sampled (0.1 ms steps)')
print('-- own time, us a request');[print(f'{c/40:8.1f}  {k[-110:]}') for k,c in own.most_common(45)]
print('-- with what it calls');[print(f'{c/40:8.1f}  {k[-110:]}') for k,c in inc.most_common(75)]
P
done
kill $N $P
