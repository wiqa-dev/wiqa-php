# Wiqa for PHP (وِقاء)

[![tests](https://github.com/wiqa-dev/wiqa-php/actions/workflows/tests.yml/badge.svg)](https://github.com/wiqa-dev/wiqa-php/actions/workflows/tests.yml)
[![Packagist](https://img.shields.io/packagist/v/wiqa/wiqa.svg)](https://packagist.org/packages/wiqa/wiqa)
[![License: FSL-1.1-ALv2](https://img.shields.io/badge/license-FSL--1.1--ALv2-blue.svg)](LICENSE)

```bash
composer require wiqa/wiqa
```

In-app protection for PHP web apps (PHP 8.2 or newer): Laravel, Symfony, Slim and other PSR-15 apps, and PHP without a framework. Free, no dependencies, no extension to install, and nothing leaves your server. Website: [wiqa.shift-agency.net](https://wiqa.shift-agency.net) · Node: [wiqa-node](https://github.com/wiqa-dev/wiqa-node) · Python: [wiqa-python](https://github.com/wiqa-dev/wiqa-python) · [العربي ↓](#بالعربي)

It flags user input only when it reaches a dangerous call **in a dangerous shape**: user text that changes a SQL statement or a shell command, a path that leaves its folder, a host the user chose that resolves inside your network, a record id that opens someone else's data, an upload that is not what it claims to be. Ordinary text, Arabic included, passes.

The checks are written in PHP and follow the same rules as the Wiqa engine that the Node and Python packages run.

## Use

### Laravel (11, 12 and 13)

`composer require wiqa/wiqa` is all: Laravel finds the package by itself and it starts in `monitor` mode. Read the log for a few days, then add to `.env`:

```ini
WIQA_MODE=block
```

For the other settings: `php artisan vendor:publish --tag=wiqa-config`, which makes `config/wiqa.php`.

### Symfony (6.4, 7.4 and 8)

```php
// config/bundles.php
return [
    // ...
    Wiqa\Symfony\WiqaBundle::class => ['all' => true],
];
```

```yaml
# config/packages/wiqa.yaml
wiqa:
    mode: monitor   # then block
```

Doctrine, the HTTP client, Twig and the security bundle's logins are watched when the app has them.

### Slim and other PSR-15 apps

```php
use Wiqa\Psr\Protect;
use Wiqa\Wiqa;

$wiqa = new Wiqa(['mode' => 'monitor']);
$app->add(new Protect($wiqa, $app->getResponseFactory()));   // the last add(): in Slim that is the outermost
```

This judges the request and the answer. For the calls in between, see [Calls to guard yourself](#calls-to-guard-yourself).

### PHP without a framework

```php
require __DIR__ . '/vendor/autoload.php';

Wiqa\Wiqa::protect(['mode' => 'monitor']);   // before anything else on the page
```

The page is held back until it ends, so that a refusal can take its place even after some output. From 1,000,000 bytes on it is sent while it is made.

### WordPress

Install the library with Composer, then copy [`wordpress/wiqa.php`](wordpress/wiqa.php) to `wp-content/mu-plugins/wiqa.php`. The file looks for `vendor/autoload.php` under `ABSPATH`, `WP_CONTENT_DIR`, and the parent of `ABSPATH`, in that order. It starts in monitor mode. Set constants in `wp-config.php` before switching to block mode:

```php
define('WIQA_MODE', 'block');
define('WIQA_OPTIONS', ['loginLimit' => 5]);
```

The must-use plugin captures the request before WordPress adds slashes, checks `wpdb` queries with MySQL rules, and checks outgoing WordPress HTTP API requests, including redirects after a visitor-selected destination. The plain-PHP answer check sees WordPress `Location` headers, including those made by `wp_redirect()`. It records `wp_login` and `wp_login_failed`. WordPress editor fields (`content`, `post_content`, `excerpt`, `post_excerpt`) may contain HTML on `wp-admin/post.php`, `wp-admin/admin-ajax.php`, and `/wp-json/wp/v2/` routes; only the XSS request check is skipped for those fields. WordPress must still sanitize content for users without `unfiltered_html`. The SQL check remains active on these routes. `WIQA_OPTIONS` accepts the [same options](#all-options) as other PHP apps.

### Calls to guard yourself

Laravel's and Symfony's calls are watched for you (see the table below). So are PHP's own functions where a class of your app calls them: `exec("convert $file")` in `App\Http\Controllers\Photo` is judged as it stands, and so are `shell_exec`, `proc_open`, `fopen`, `file_get_contents`, `unlink`, `curl_init`, `curl_setopt`, `mysqli_query`, `pg_query` and the like. Code in a namespace asks for `App\Http\Controllers\exec` before PHP's `exec`, and Wiqa puts it there when composer loads the class. `'nativeCalls' => false` turns this off.

That does not reach a call written `\exec(...)`, `use function exec`, backticks, `include`, methods such as `$mysqli->query()`, and code that has no namespace or is not a class composer loads, such as `routes/web.php` and pages without a framework. There, put Wiqa at the call:

```php
use Wiqa\Pdo\Pdo;
use Wiqa\Wiqa;

$pdo = new Pdo($dsn, $user, $password);                      // instead of new \PDO(...); it is a \PDO
$pdo = Pdo::open($dsn, $user, $password);                    // the same, as \Pdo\Mysql, \Pdo\Pgsql or \Pdo\Sqlite on PHP 8.4

mysqli_query($db, Wiqa::sql($sql));                         // mysqli
exec(Wiqa::command("convert $file out.png"));               // exec, shell_exec, proc_open, new Process(...)
readfile(Wiqa::file("$folder/$name"));                      // fopen, file_get_contents, include...
$json = file_get_contents(Wiqa::url($url));                 // curl, SoapClient...
```

With Doctrine DBAL outside Symfony: `$config->setMiddlewares([new \Wiqa\Symfony\Doctrine\Middleware()])`. With Guzzle outside Laravel use `Wiqa::url($url)`.

### Modes

- `monitor`: nothing changes for your users. Each finding is logged with the reason in Arabic and English and how to fix it.
- `monitor` also means a mistake of Wiqa's own never reaches your app: the check that failed is skipped and a line in the log names it. In `block` that request fails instead, so an attack cannot get through by breaking a check.
- `block`: the dangerous call is stopped before it runs and the request gets `403`, even when your code catches the exception (`Wiqa\Blocked`) and tries to answer 200 or 500.

### All options

A name that is not in this table does nothing, and the log says so. The names are the same in `config/wiqa.php`, `wiqa.yaml`, `new Wiqa([...])` and `Wiqa::protect([...])`.

| Option | Default | What it does |
|---|---|---|
| `mode` | `'monitor'` | `'monitor'` logs only; `'block'` stops the attack with a 403 |
| `onFinding` | none | called with `(Wiqa\Finding $finding, string $path)` for each finding, to send it to your own alerts |
| `blockMessage` | `'تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons.'` | the `detail` text a blocked user sees |
| `banAfter` | `0` (off) | ban an address after this many attacking requests within `banMinutes` |
| `banMinutes` | `15` | how long a ban lasts, and the window attacks are counted in |
| `bansFile` | none | a file bans are also written to, one line each. Apps that use the same file share their bans; the Node and Python packages write the same lines |
| `banMessage` | Arabic + English, with `{minutes}` | the `detail` a banned user sees |
| `clientIpHeader` | none | the header your proxy puts the visitor's address in: `'cf-connecting-ip'`, `'x-real-ip'`, `'x-forwarded-for'`. In Laravel and Symfony set the framework's trusted proxies instead: Wiqa takes the address they give |
| `trustedProxies` | `1` | how many of your proxies add to `X-Forwarded-For` (it is read from the right) |
| `loginLimit` | `0` (off) | failed sign-ins on one account from one address before its next sign-in answers 429 |
| `loginMinutes` | `15` | how long a login lock lasts |
| `hideErrors` | `true` | in block mode, a 5xx page that shows a stack trace or a database error is replaced by a plain 500 with a reference |
| `crossSite` | `'log'` | requests the browser marks as coming from another site with your cookies (CSRF): `'off'`, `'log'` or `'block'` |
| `trustedOrigins` | `[]` | sites allowed to post back through the browser, such as a payment page: `['https://accept.paymob.com']` |
| `redirectHosts` | `[]` | outside sites the app may send visitors to: `['pay.example.com', '.partner.org']` (a leading dot allows subdomains) |
| `massAssignment` | `'log'` | privileged fields saved straight from the request: `'off'`, `'log'` or `'block'` |
| `internalHosts` | `[]` | internal services users may name, exactly: `['10.0.0.5:9100']`. Passes only when the user sent the address alone; a URL to it is still judged |
| `htmlFields` | `[]` | body fields that hold HTML on purpose, by path (`*` is one part of it): `['/admin/posts/*' => ['content', 'blocks.html']]`. Skips the XSS check only, so clean the HTML before showing it |
| `paths` | `[]` | what is only logged on one path: `['/webhooks/github' => 'monitor', '/admin/posts/*' => ['xss']]`. See [Exceptions for one path](#exceptions-for-one-path) |
| `nativeCalls` | `true` | judge PHP's own `exec`, `fopen`, `curl_init`, `mysqli_query`... where classes of the app call them. See [Calls to guard yourself](#calls-to-guard-yourself) |
| `eventsFile` | none | a JSON-lines file of events for the monthly report (times, kinds, paths and addresses; never what was typed) |
| `stateDir` | `storage/framework/wiqa` in Laravel, `var/wiqa` in Symfony, else a folder in the system's temporary one | where ban and login counts are kept between requests, in small files with hashed names. It has to be writable by the app's user, and one server's: several servers count apart |

### Exceptions for one path

```php
'paths' => [
    '/webhooks/github' => 'monitor',   // nothing is refused here, everything is still logged
    '/admin/posts/*' => ['xss'],       // the XSS check only logs here, every other check still refuses
],
```

- The path has to be written exactly as declared; one final `/` is ignored and `*` stands for exactly one part. `//`, `%2F`, `..` or upper case do not get the exception.
- Nothing is excepted by default, and a mistake in a path or in the name of a check stops the app at start.
- Attacks on a path set to `'monitor'`, and findings of a check that is turned off, ban nobody. A path set to `'monitor'` also answers banned addresses.
- The names are the kinds you see in the log: `sql-injection`, `xss`, `nosql-operator`, `path-traversal`, `ssrf`, `idor`, `cross-site-request`, `malicious-upload`...

Keep the exception as small as you can: name the check before you turn a whole path to `'monitor'`.

### What a blocked user sees

```json
{"detail": "تم رفض الطلب لأسباب أمنية. / Request blocked for security reasons.",
 "error": "blocked_by_wiqa", "kind": "sql-injection", "reference": "9f3a1c2e"}
```

The explanation and the fix stay in your log. The user gets only a `reference` that matches the log line (`ref=9f3a1c2e`), so support can find the exact event.

### Bans and login limits

```php
'banAfter' => 5,       // 5 attacking requests within banMinutes: banned
'loginLimit' => 5,     // 5 failed sign-ins on one account from one address: 429
```

- A banned address gets `403` with `error: "banned_by_wiqa"` and a `Retry-After` header. In monitor mode nobody is banned; the log says `would-ban`, so you can pick a number safely.
- Behind a proxy or Cloudflare every request seems to come from the proxy. Set your framework's trusted proxies, or `clientIpHeader`, or one attacker could get everyone banned. Name only a header your own proxy sets: a visitor can fake any other. Loopback addresses are never banned.
- Laravel's and Symfony's own logins tell Wiqa whether a sign-in worked. In an app that signs users in by itself, call `Wiqa::signedIn(true)` or `Wiqa::signedIn(false)`. Without that, a request with a password-like field answered 400, 401, 403 or 422 counts as failed (the same form sent again after a 400 or 422 with the same password, to correct a phone number for example, is no new guess), and a login page that answers a wrong password with 200 or 302 is not seen. Where the password itself is what your sign-up refuses, set the path aside: `'paths' => ['/signup' => ['brute-force']]`.

### Stop users opening each other's records (IDOR, opt-in)

Say who owns what once at start, and who the user is after they are signed in:

```php
Wiqa::ownedBy(Order::class, 'user_id', sharedIf: fn (array $row) => $row['public']);   // an Eloquent model or a table name
Wiqa::setUser($user->id, also: [$user->team_id], admin: $user->is_admin);
```

A request is flagged only when the user named the record (its id is in the path or an id-like field), and the record belongs to someone else. A user opening their own records in order is never stopped. Before a `SELECT`, `UPDATE` or `DELETE` that names that table's records by an id from the request, Wiqa reads their owner column with one extra query on the same connection. A new rule can start with `monitor: true`, which only logs. Requests without `setUser` are not checked.

### Monthly report in Arabic

With `eventsFile` set, one command makes one Arabic page for the site owner:

```bash
vendor/bin/wiqa report storage/logs/wiqa.jsonl --month 2026-12 --site "متجر الريحان" -o report.html
```

The page holds counts, kinds, attacked paths, days, bans and code weaknesses to fix; nothing the attacker typed, because the file never had it. It is the same page the Node and Python packages make.

## What it covers

| Attack | Laravel | Symfony | PSR-15 / Slim, plain PHP |
|---|---|---|---|
| SQL injection | every query of `DB` and Eloquent | every query of Doctrine DBAL 3.8+ and 4 (so the ORM too) | `Wiqa\Pdo\Pdo`, `Wiqa::sql()` |
| Second-order SQL injection (text read back from the database in the same request) | yes | yes | with `Wiqa\Pdo\Pdo` |
| Someone else's record, by id (needs `ownedBy` and `setUser`) | yes | yes | with `Wiqa\Pdo\Pdo` |
| Mass assignment of privileged fields (`role`, `is_admin`, `balance`...) | yes | yes | with `Wiqa\Pdo\Pdo` |
| Command injection | `Process` facade; else `Wiqa::command()` | `Wiqa::command()` | `Wiqa::command()` |
| Path traversal | `File` facade, files the app answers with; else `Wiqa::file()` | files the app answers with; else `Wiqa::file()` | files the app answers with as a stream (PSR-15); else `Wiqa::file()` |
| SSRF, each redirect included | `Http` facade; else `Wiqa::url()` | the `http_client` service and scoped clients; else `Wiqa::url()` | `Wiqa::url()`, without redirects |
| Template injection | `Blade::render()` | `createTemplate()` of the `twig` service | no |
| XSS, NoSQL operators, ReDoS, serialized PHP objects and XML external entities in the request | yes | yes | yes |
| Uploads that are not what they claim | yes | yes | yes |
| Open redirect, error-page leaks, risky cookies and CORS in the answer | yes | yes | yes |
| Cross-site requests (CSRF), bans | yes | yes | yes |
| Login brute force | yes | yes | yes, see above |

What counts as user input: query and form fields, JSON at any depth (also JSON or base64 sent inside a value), path segments, cookies, `User-Agent`, `Referer` and custom `X-*` headers, multipart fields and file names. For SQL and shell commands a value is also looked for as an app may have changed it first: in capitals, one item or one word of it, decoded once more, without tags or with other spaces. A request too large or too deep to inspect whole is reported as `oversized-input` and refused in block mode: over 8 MB of JSON or text, over 256 levels, or over 500,000 values. Uploaded files do not count toward that.

SQL is read by the rules of the server it goes to: MySQL and MariaDB, PostgreSQL, SQLite, SQL Server and Oracle. MySQL, PostgreSQL and SQLite were tried on real servers; the rules for SQL Server and Oracle are only tested as text.

## Not covered

- PHP's own functions where the class that calls them is not reached (see [Calls to guard yourself](#calls-to-guard-yourself)): `\exec(...)`, `use function exec`, backticks, code without a namespace, `include`. Also calls that vendor packages make, redirects that curl follows by itself, and the objects `new Process(...)`, `SoapClient`, `mysqli`, `new PDO(...)` and Doctrine's `getNativeConnection()`.
- `unserialize()` and the XML functions themselves: serialized objects and external entities are caught in the request, not where they are read.
- A visitor who types a literal piece of the app's own raw SQL into a value that is pasted there (`name,price` or `order by name` in a search built by hand) can be refused. So can a bound value that repeats a part of that same statement with its signs (`price < 100` in a search whose SQL holds `price < 100`): Wiqa sees the text in the statement and does not know that it came from you. And a visitor-chosen column or direction in `ORDER BY` (`name desc`) passes, so allow only the columns you mean.
- A value the app changes in a way of its own before it goes into raw SQL or a command: letters after the first quote replaced by others, or the text cut at an uncommon length. Common changes are looked for: Arabic letters, vowels and digits made alike, accents removed, full width signs, another name before the quote, common lengths, the text reversed. Bind the parameters there.
- JSON whose field names start with `$`, as some .NET and Java APIs send (`$type`, `$values`): they look like MongoDB operators and are refused in block mode. Name `nosql-operator` in `paths` for those addresses.
- After `Wiqa::url($url)` the client asks for the name's address again, which a hostile DNS server can answer differently, and it follows redirects by itself. Laravel's and Symfony's own clients connect to the address that was judged and have each redirect judged.
- A host that is a bare word (`localhost`, `redis`) and not in a URL is not looked for in what the user sent.
- Text read back from the database is not remembered from `query()` on persistent PDO connections, or with `PDO::FETCH_LAZY`. On a connection with a statement class of the app's own (`PDO::ATTR_STATEMENT_CLASS`), the values of a prepared statement are not judged: no `ownedBy`, no mass assignment there. The SQL text still is.
- Ownership of records that only decide which other rows are returned (`WHERE order_id IN (SELECT id FROM orders WHERE id = ?)`), and conditions other than `=`, `IN`, `= ANY` and `BETWEEN` on the id (`LIKE`, `<`, `id + 0`). Filter by the owner there.
- Weak password hashing and JWT misuse, which the Node and Python packages warn about.
- In WordPress, `wpdb` calls made before must-use plugins load, direct `mysqli` or PDO calls, and HTTP clients outside WordPress's HTTP API are not watched automatically. Use the guarded calls at those other calls. WordPress HTTP redirects are checked only after a visitor-selected initial destination. A URL changed by another Requests hook after Wiqa's redirect hook is outside this check.
- An answer that is streamed has already begun when a refusal comes: the dangerous call does not run and the stream ends, but the status is already sent.
- A text without spaces that is a regular expression with a nested quantifier (`(a+)+`) is refused in block mode wherever it is sent. Inside a sentence it passes.
- The user's text that is only an internal address (`127.0.0.1`), while the same request makes the app call a service on that address: the call is refused, unless you list the service in `internalHosts`.
- An upload whose text needs the file's meaning to be judged (a macro inside an Office file, a crafted font): Wiqa is not an antivirus.
- PHP without a framework, in block mode: the page is held back until it ends or reaches 1 MB, so that a refusal can take its place. A page of type `text/event-stream` or with `X-Accel-Buffering: no` is sent as it is made; any other that has to stream calls `ob_flush()` before `flush()`. Before `readfile()` of a large file call `while (ob_get_level()) ob_end_clean();`, as PHP's manual says, or the file has to fit into the memory. Monitor mode holds nothing, and so does not see what an error page of such an app shows.
- Servers that work on several requests at once in one PHP process (Swoole coroutines, ReactPHP, AMPHP): a second request would join the first. One request at a time per process is what PHP-FPM, Apache, `php -S` and worker mode do.
- General rate limiting (requests per minute): use your proxy or your framework's limiter.

## بالعربي

<div dir="rtl">

وِقاء لـ PHP بتشتغل جوه تطبيقك: بتشوف الأمر اللي الكود هيبعته للداتابيز أو للسيرفر بالظبط، وبتوقف الهجمة قبل ما تتنفذ، وبتكتب في اللوج اللي حصل بالعربي ومعاه الحل.

- **Laravel**: اكتب `composer require wiqa/wiqa` وخلاص، هتبدأ تراقب لوحدها. لما تطمن من اللوج حط `WIQA_MODE=block` في ملف `.env`.
- **Symfony**: ضيف `Wiqa\Symfony\WiqaBundle` في `config/bundles.php`، والوضع في `config/packages/wiqa.yaml`.
- **Slim** وأي تطبيق PSR-15: ضيف `Wiqa\Psr\Protect` آخر واحدة.
- **PHP من غير framework**: `Wiqa::protect(['mode' => 'monitor'])` أول سطر في الصفحة، و`new Wiqa\Pdo\Pdo(...)` بدل `new PDO(...)`.
- **الدوال الأصلية بتاعة PHP** زي `exec` و`file_get_contents` و`curl_init` و`mysqli_query` بتتراقب لوحدها جوه الكلاسات بتاعتك. في أي مكان تاني (صفحة من غير framework أو `routes/web.php`) حط `Wiqa::command()` أو `Wiqa::file()` أو `Wiqa::url()` أو `Wiqa::sql()` حوالين القيمة.
- **WordPress**: انسخ `wordpress/wiqa.php` في `wp-content/mu-plugins`، والتفاصيل فوق.
- **لو ورا Cloudflare أو nginx** لازم تعرّف الـ framework بالـ proxy، أو تحدد `clientIpHeader`، وإلا كل الطلبات هتبان جاية من نفس العنوان.
- **صفحة واحدة فيها مشكلة؟** استخدم `paths`، وسمّي الفحص اللي عايز توقفه فيها بس.
- **بيانات حد تاني** (IDOR): قولها مين المستخدم بـ `Wiqa::setUser($user->id)` ومين صاحب السجل بـ `Wiqa::ownedBy('orders', 'user_id')`.
- **التقرير الشهري بالعربي**: شغّل `eventsFile`، وآخر الشهر اكتب `vendor/bin/wiqa report` ومعاه اسم الملف.
- **اللي مش بتغطيه** مكتوب كله فوق تحت «Not covered».

لو لقيت ثغرة في وِقاء نفسها، شوف [SECURITY.md](SECURITY.md).

</div>

## Security

Found a way past Wiqa? Please report it privately. See [SECURITY.md](SECURITY.md).

## Tests

`vendor/bin/phpunit` runs 443 tests; 24 of them need `WIQA_MYSQL` and `WIQA_PGSQL` to name real servers. What was run for this version:

- all of them on PHP 8.2 with Laravel 12, on PHP 8.3, 8.4 and 8.5 with Laravel 13, those without a framework on PHP 8.6, and, those for PSR-15 and Symfony aside, on PHP 8.2 with Laravel 11. Composer no longer installs Laravel 11 by itself, because of its open security advisories;
- one shop on Laravel 13 with 24 attacks and 164 ordinary visits, on SQLite, MySQL and PostgreSQL: each attack works without Wiqa, none works in block mode, and every ordinary answer is the same with and without it;
- small apps asked over HTTP without Wiqa, in monitor and in block mode: PHP without a framework, Slim 4, Symfony 6.4, 7.4 and 8.2, with Doctrine DBAL 3 and 4. The one without a framework and Symfony also on MySQL and PostgreSQL through `pdo` and, in Symfony, `mysqli` and `pgsql`;
- BookStack 26.12, a large Laravel app, its own 1,721 tests run with and without Wiqa in block mode: no ordinary request is refused. What changed is that scripts, `javascript:` links and disguised PHP files that its tests send are refused before the app cleans them, and that error pages no longer show the code;
- WordPress 6.9: 26 pages and forms, with the editor and the settings, are the same with and without Wiqa; attacks on a plugin with holes are refused;
- a shop with holes on purpose: 116 attacks that work without Wiqa, all refused, and 131 harmless requests, all the same;
- 84 pages that fail in odd ways (out of memory, endless output, broken JSON, a folder nobody can write to): Wiqa stops none that worked, but for JSON nested 400 levels deep, which it refuses;
- the package installed in an empty Laravel app (`tests/smoke/laravel.sh`);
- the rules compared with the Wiqa engine on 400,000 random statements and 50,000 cases for each other check, and with what it says an app may make of a text (spaces taken out, one line or word of it, decoded again): 280 of 600,604 forms of random texts are not looked for here, and those we read are broken pieces that do nothing;
- 84,313 Arabic texts, each in 6 statements built by hand: none refused.

An ordinary form request with 7 statements took about 0.65 ms more in block mode, on a desktop computer. A text of 200,000 characters took 0.1 s, a request with 20,000 values 0.8 s, 1 MB of HTML up to 1.4 s.

The servers were PHP's own and, for the app without a framework, `php-cgi` over FastCGI. Not tried: PHP-FPM behind nginx, Apache, Octane, FrankenPHP and RoadRunner.

## License

[FSL-1.1-ALv2](LICENSE) (Functional Source License). In short, and the license text is what counts:

- **You can** use Wiqa for free in your own apps, commercial ones included, and set it up in your clients' apps.
- **You can** read, change and share the code.
- **You cannot** offer it, or a modified copy, as a commercial product or service that competes with Wiqa.
- Each version also becomes available under Apache-2.0 two years after its release.

<div dir="rtl">

### الرخصة بالعربي

مجانية على مواقعك ومواقع عملائك، حتى لو بتكسب منها. الممنوع إن حد ياخد وِقاء أو نسخة معدلة منها ويبيعها كمنتج منافس. وكل نسخة بتبقى متاحة كمان برخصة Apache-2.0 بعد سنتين من نزولها.

</div>
