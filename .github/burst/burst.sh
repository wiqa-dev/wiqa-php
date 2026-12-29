#!/usr/bin/env bash
# burst.sh <node|python|php> <library folder>: a shop on a real MySQL, 100 requests sent at the same moment.
# Without a library, with Wiqa, and with Aikido Zen, all three running, taking turns.
set -euo pipefail
L=$1; LIB=$(cd "$2" && pwd); OLD=$(cd "$3" && pwd); H=$(cd "$(dirname "$0")" && pwd); W=$(mktemp -d); cp "$H"/app.* "$W/"; cd "$W"; export LIB
sudo systemctl start mysql
mysql -uroot -proot -h127.0.0.1 2>/dev/null <<'SQL'
SET GLOBAL max_connections = 500;
CREATE DATABASE shop CHARACTER SET utf8mb4; USE shop;
CREATE TABLE p (id INT PRIMARY KEY, name VARCHAR(100), note TEXT, KEY (name));
INSERT INTO p WITH RECURSIVE n AS (SELECT 1 i UNION ALL SELECT i+1 FROM n WHERE i<500) SELECT i, CONCAT('منتج رقم ', i), 'وصف المنتج، مقاس ''كبير'' ولون أزرق وصف المنتج، مقاس ''كبير'' ولون أزرق' FROM n;
CREATE USER shop@'%' IDENTIFIED WITH mysql_native_password BY 'shop'; GRANT ALL ON shop.* TO shop@'%';
SQL
echo '{"name":"منتج رقم 7","phone":"0100","address":"شارع التحرير، الدور 3","note":"من فضلك '"'بسرعة'"'","items":[{"id":3,"qty":2},{"id":9,"qty":1}]}' > order.json
echo '{"name":"x'"'"' OR 1=1 -- ","items":[{"id":3},{"id":9}]}' > attack.json
declare -A PORT=([none]=18101 [wiqa]=18102 [other]=18103 [old]=18104)
case $L in
  node) npm init -y >/dev/null; npm i --silent express mysql2 @aikidosec/firewall; npm ls --depth=0;;
  python) python3 -m venv v; v/bin/pip -q install flask gunicorn pymysql cryptography aikido_zen; v/bin/pip freeze | grep -i "flask\|zen\|pymysql\|gunicorn"; ln -s "$LIB/wiqa" wiqa
    printf 'import aikido_zen.decorators.gunicorn as aik\n\n\n@aik.post_fork\ndef post_fork(server, worker):\n    pass\n' > zen.py;; # as their guide asks
  php) mkdir lib; cp -r "$LIB/src" "$LIB/composer.json" lib/; [ ! -d "$LIB/lib" ] || cp -r "$LIB/lib" lib/; composer install -q --working-dir=lib --no-dev -o; mkdir libold; cp -r "$OLD/src" "$OLD/composer.json" libold/; composer install -q --working-dir=libold --no-dev -o; NEWL=$W/lib; OLDL=$W/libold
    cp -r /etc/php/8.3/fpm/conf.d clean
    curl -sLO https://github.com/AikidoSec/firewall-php/releases/download/v1.6.2/aikido-php-firewall.x86_64.deb; sudo dpkg -i -E aikido-php-firewall.x86_64.deb 2>&1 | tail -5; ls /etc/php/8.3/fpm/conf.d | grep -i aikido || true;;
esac
for m in none wiqa old other; do
  export MODE=$m LIB=$NEWL; [ $m = old ] && export MODE=wiqa LIB=$OLDL; export PORT_=${PORT[$m]}; block=; [ $m = other ] && block="AIKIDO_BLOCK=true"
  case $L in
    node) env $block PORT=$PORT_ node --no-warnings app.js > $m.log 2>&1 & ;;
    python) conf=; [ $m = other ] && conf='-c zen.py'; env $block v/bin/gunicorn $conf -w 4 --threads 8 -b 127.0.0.1:$PORT_ --backlog 2048 app:app > $m.log 2>&1 & ;;
    php)
      printf '[global]\ndaemonize=no\nerror_log=%s\n[w]\nlisten=%s\nlisten.backlog=2048\npm=static\npm.max_children=16\nclear_env=no\ncatch_workers_output=yes\nphp_admin_value[opcache.validate_timestamps]=0\n' $W/$m.fpm.log $W/$m.sock > $m.conf
      scan=$W/clean; [ $m = other ] && scan=/etc/php/8.3/fpm/conf.d
      env $block STATE=$W/state PHP_INI_SCAN_DIR=$scan /usr/sbin/php-fpm8.3 -F -y $m.conf > $m.log 2>&1 &
      cat > $m.nginx <<N
daemon off; pid $W/$m.pid; error_log $W/$m.nlog; events { worker_connections 2048; }
http { access_log off; client_body_temp_path $W; fastcgi_temp_path $W; proxy_temp_path $W; uwsgi_temp_path $W; scgi_temp_path $W;
server { listen 127.0.0.1:$PORT_ backlog=2048; location / { include /etc/nginx/fastcgi_params; fastcgi_param SCRIPT_FILENAME $W/app.php; fastcgi_pass unix:$W/$m.sock; } } }
N
      /usr/sbin/nginx -c $W/$m.nginx & ;;
  esac
done
sleep 8
[ $L != php ] || PHP_INI_SCAN_DIR=$W/clean php-fpm8.3 -i | grep -E '^opcache.enable |^aikido' || true
J='content-type: application/json'
for m in none wiqa old other; do
  u=http://127.0.0.1:${PORT[$m]}
  echo "$m: order $(curl -s -w ' %{http_code}' -H "$J" --data-binary @order.json $u/order) | attack $(curl -s -o /dev/null -w '%{http_code}' -H "$J" --data-binary @attack.json $u/attack)"
  oha --no-tui -n 3000 -c 20 -m POST -H "$J" -D order.json $u/order | grep -E "Success|50.00%"
done
python3 - "$W" <<'P'
import json,subprocess,sys,statistics as st,collections
port={'none':18101,'wiqa':18102,'other':18103,'old':18104}; r=collections.defaultdict(list)
def go(m,n,c):
    o=subprocess.run(['oha','--no-tui','--output-format','json','-n',str(n),'-c',str(c),'-m','POST','-H','content-type: application/json','-D','order.json',f'http://127.0.0.1:{port[m]}/order'],capture_output=True,text=True).stdout
    j=json.loads(o); bad=n-j['statusCodeDistribution'].get('200',0); s=j['summary']; return s['total']*1000,s['average']*1000,s['slowest']*1000,bad,j['latencyPercentiles']['p50']*1000
order=list(port)
for k in range(30):
    for m in order[k%4:]+order[:k%4]: r[m].append(go(m,100,100))
    
one=collections.defaultdict(list)
for k in range(5):
    for m in order[k%4:]+order[:k%4]: one[m].append(go(m,200,1))
print('100 AT ONCE, middle of 30 bursts, ms | all 100 done | average wait | slowest | not 200 | ONE ALONE (middle of 5 x 200)')
for m in order:
    c=list(zip(*r[m])); print(f'RESULT {m} | {st.median(c[0]):.1f} ({min(c[0]):.1f}..{max(c[0]):.1f}) | {st.median(c[1]):.1f} | {st.median(c[2]):.1f} | {sum(c[3])} | {st.median(x[4] for x in one[m]):.3f}')
P
tail -n 5 *.log | cut -c1-300
jobs -p | xargs -r kill || true

sleep 1
if [ "${PROFILE:-}" = 1 ]; then
cat > pre.php <<'P'
<?php
$GLOBALS['__p'] = new ExcimerProfiler; $GLOBALS['__p']->setPeriod(0.0001); $GLOBALS['__p']->setEventType(EXCIMER_REAL); $GLOBALS['__p']->start();
register_shutdown_function(static fn () => register_shutdown_function(static fn () => register_shutdown_function(static function () { $GLOBALS['__p']->stop(); file_put_contents(getenv('OUT'), $GLOBALS['__p']->getLog()->formatCollapsed(), FILE_APPEND); })));
P
echo "extension=excimer.so" > clean/30-excimer.ini
printf '[global]\ndaemonize=no\nerror_log=%s\n[w]\nlisten=%s\npm=static\npm.max_children=1\nclear_env=no\nphp_admin_value[opcache.validate_timestamps]=0\nphp_admin_value[auto_prepend_file]=%s\n' $W/p.fpm.log $W/wiqa.sock $W/pre.php > p.conf
rm -f wiqa.sock; MODE=wiqa LIB=$NEWL STATE=$W/state OUT=$W/out.txt PHP_INI_SCAN_DIR=$W/clean php-fpm8.3 -F -y p.conf & sleep 2
/usr/sbin/nginx -c $W/wiqa.nginx & sleep 1
oha --no-tui -n 300 -c 1 -m POST -H "$J" -D order.json http://127.0.0.1:18102/order >/dev/null; : > out.txt
oha --no-tui -n 6000 -c 1 -m POST -H "$J" -D order.json http://127.0.0.1:18102/order | grep -E "Success|50.00%"
python3 - out.txt <<'P'
import sys,collections
own=collections.Counter();inc=collections.Counter();n=0
for l in open(sys.argv[1],errors='replace'):
    s,c=l.rsplit(' ',1);c=int(c);f=s.split(';');n+=c;own[f[-1]]+=c
    for x in set(f):inc[x]+=c
print('sampled us/request',n/60)
print('-- own');[print(f'{c/60:8.1f}  {k[-110:]}') for k,c in own.most_common(50)]
print('-- with what it calls');[print(f'{c/60:8.1f}  {k[-110:]}') for k,c in inc.most_common(70)]
P
jobs -p | xargs -r kill || true
fi
