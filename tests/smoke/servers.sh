#!/bin/sh
# Runs PlainTest, the page without a framework over real HTTP, behind the servers most PHP sites use: nginx with PHP-FPM,
# Apache with PHP-FPM, and Apache with PHP inside it (mod_php). Every server runs as this user, on ports of its own.
#
#   sh tests/smoke/servers.sh nginx-fpm|apache-fpm|apache-mod
#
# PHP_FPM_BIN names the FPM program, PHP_MODULE the file of mod_php (libphp8.3.so).
set -eu

kind=${1:?nginx-fpm, apache-fpm or apache-mod}
package=$(cd "$(dirname "$0")/../.." && pwd)
page=$package/tests/Fixtures/site.php
fpm=${PHP_FPM_BIN:-php-fpm}
modules=/usr/lib/apache2/modules
work=$(mktemp -d)
pids=
trap 'for pid in $pids; do kill "$pid" 2>/dev/null || true; done; wait 2>/dev/null || true; rm -rf "$work"' EXIT
mkdir "$work/state-monitor" "$work/state-block" "$work/tmp"

start_fpm() {
    cat > "$work/fpm.conf" <<CONF
[global]
error_log = $work/fpm.log
daemonize = no
[www]
listen = $work/fpm.sock
pm = static
pm.max_children = 4
catch_workers_output = yes
php_admin_flag[display_errors] = on
php_admin_flag[html_errors] = off
php_admin_value[output_buffering] = 0
CONF
    "$fpm" -y "$work/fpm.conf" &
    pids="$pids $!"
}

nginx_site() { # mode, port
    cat <<CONF
    server {
        listen 127.0.0.1:$2;
        location / {
            include /etc/nginx/fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $page;
            fastcgi_param WIQA_MODE $1;
            fastcgi_param WIQA_STATE $work/state-$1;
            fastcgi_buffering off;
            fastcgi_pass unix:$work/fpm.sock;
        }
    }
CONF
}

start_nginx() {
    {
        echo "daemon off; pid $work/nginx.pid; error_log $work/server.log; events {}"
        echo "http { access_log off; client_body_temp_path $work/tmp; fastcgi_temp_path $work/tmp; proxy_temp_path $work/tmp; uwsgi_temp_path $work/tmp; scgi_temp_path $work/tmp;"
        nginx_site monitor 18081
        nginx_site block 18082
        echo "}"
    } > "$work/nginx.conf"
    nginx -e "$work/server.log" -c "$work/nginx.conf" &
    pids="$pids $!"
}

apache_site() { # mode, port
    cat <<CONF
Listen 127.0.0.1:$2
<VirtualHost 127.0.0.1:$2>
    AliasMatch ^/ $page
    SetEnv WIQA_MODE $1
    SetEnv WIQA_STATE $work/state-$1
</VirtualHost>
CONF
}

start_apache() { # the lines that hand the page to PHP
    {
        echo "ServerRoot $work"
        echo "ServerName localhost"
        echo "PidFile $work/apache.pid"
        echo "ErrorLog $work/server.log"
        echo "LoadModule mpm_${2}_module $modules/mod_mpm_$2.so"
        for name in authz_core alias env; do echo "LoadModule ${name}_module $modules/mod_$name.so"; done
        echo "$1"
        echo "<Directory />"
        echo "    Require all granted"
        echo "</Directory>"
        apache_site monitor 18081
        apache_site block 18082
    } > "$work/apache.conf"
    # in a session of its own: a stopping Apache signals its whole process group, which would be the caller's too
    setsid apache2 -d "$work" -f "$work/apache.conf" -DFOREGROUND &
    pids="$pids $!"
}

case $kind in
    nginx-fpm)
        start_fpm
        start_nginx
        ;;
    apache-fpm)
        start_fpm
        start_apache "LoadModule proxy_module $modules/mod_proxy.so
LoadModule proxy_fcgi_module $modules/mod_proxy_fcgi.so
<FilesMatch \"\\.php\$\">
    SetHandler \"proxy:unix:$work/fpm.sock|fcgi://localhost/\"
</FilesMatch>
<Proxy \"fcgi://localhost/\" flushpackets=on>
</Proxy>" event
        ;;
    apache-mod)
        start_apache "LoadModule php_module ${PHP_MODULE:?the file of mod_php}
<FilesMatch \"\\.php\$\">
    SetHandler application/x-httpd-php
</FilesMatch>
php_admin_flag display_errors on
php_admin_flag html_errors off
php_admin_value output_buffering 0" prefork
        ;;
    *) echo "no such server: $kind"; exit 1 ;;
esac

for port in 18081 18082; do
    tries=0
    until curl -s -o "$work/first" "http://127.0.0.1:$port/" && grep -q ok "$work/first"; do
        tries=$((tries + 1))
        if test $tries -gt 50; then
            echo "no answer on $port"
            tail -n 20 "$work"/*.log "$work/first" 2>/dev/null || true
            exit 1
        fi
        sleep 0.2
    done
done
curl -s -I "http://127.0.0.1:18082/" | grep -i "^server:"

if ! WIQA_SERVERS="monitor=18081 block=18082" "$package/vendor/bin/phpunit" --colors=never --fail-on-skipped --filter "PlainTest|TogetherTest"; then
    tail -n 30 "$work"/*.log
    exit 1
fi
