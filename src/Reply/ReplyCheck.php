<?php

declare(strict_types=1);

namespace Wiqa\Reply;

use Wiqa\Answer;
use Wiqa\Blocked;
use Wiqa\Door\Door;
use Wiqa\Door\Login;
use Wiqa\Finding;
use Wiqa\Guard\PathGuard;
use Wiqa\Visit;

/** What the answer says about the app: where it sends the visitor, which file it sends, what an error page shows, a failed login. */
final class ReplyCheck
{
    private const ERROR = 'حصل خطأ في السيرفر. / Something went wrong on our side.';
    private const MOST_BODY = 256_000;
    private const SESSION_COOKIE = '/sess|token|auth|jwt|sid|login|remember/i';
    private const DELETING = '/max-age=0|expires=thu, 01[ -]jan[ -]1970/i';
    private const LEAKS = [
        // "#0 /app/x.php(12): f()", "in /app/x.php on line 12", "in /app/x.php:12", {"file": "/app/x.php", "line": 12}; also in JSON or HTML
        'stack-frame' => '~#\d{1,4} (?:[A-Za-z]:)?[\\\\/][^\s"\'<>]{1,500}\.php\(\d+\)|\bin (?:<b>)?(?:[A-Za-z]:)?[\\\\/][^\s"\'<>]{1,500}\.php(?:</b>)?(?: on line (?:<b>)?|:)\d+'
            . '|"file":\s*"(?:[A-Za-z]:)?[\\\\/][^"]{1,500}\.php",\s*"line":\s*\d~',
        'database-error' => '~SQLSTATE\[|PDOException|Illuminate\\\\{1,2}Database\\\\{1,2}QueryException|Doctrine\\\\{1,2}DBAL\\\\{1,2}Exception|mysqli_sql_exception'
            . '|You have an error in your SQL syntax|syntax error at or near|\bORA-\d{5}|unrecognized token: ~',
    ];

    public static function run(Visit $visit, Reply $reply): void
    {
        self::login($visit, $reply->status);
        if ($visit->blocked() !== null || $visit->answer !== null) {
            return; // the app's answer is not sent
        }
        $finding = Redirect::judge($visit, $reply->headers['location'][0] ?? '');
        if ($finding !== null) {
            $visit->collect($finding);
        }
        if ($reply->file !== null) {
            try {
                PathGuard::check($reply->file);
            } catch (Blocked) {
                return; // blocked() tells
            }
        }
        if ($reply->status >= 500 && $reply->body !== null) {
            self::errorPage($visit, substr(($reply->body)(), 0, self::MOST_BODY));
        }
        foreach (self::risky($reply->headers, $visit->facts->https) as $detail) {
            $visit->notice(new Finding('misconfig', $visit->facts->path, $detail));
        }
    }

    private static function login(Visit $visit, int $status): void
    {
        Door::countLogin($visit, $visit->signedIn ?? match (true) {
            in_array($status, Login::FAILED, true) => false,
            $status >= 200 && $status < 300 => true,
            default => null,
        }, $visit->signedIn === null && in_array($status, Login::FORM_MISTAKE, true));
    }

    private static function errorPage(Visit $visit, string $body): void
    {
        foreach (self::LEAKS as $detail => $pattern) {
            if (preg_match($pattern, $body) === 0) {
                continue;
            }
            $finding = new Finding('error-leak', $visit->facts->path, $detail);
            $visit->note($finding);
            if ($visit->blocks() && $visit->wiqa->options->hideErrors && !$visit->spares($finding->kind)) {
                $visit->answer = Answer::json(500, ['detail' => self::ERROR, 'error' => 'server_error', 'reference' => $visit->reference()]);
            }
            return;
        }
    }

    /**
     * @param array<string, list<string>> $headers
     * @return iterable<string>
     */
    private static function risky(array $headers, bool $https): iterable
    {
        $origin = trim($headers['access-control-allow-origin'][0] ?? '');
        if (($origin === '*' || $origin === 'null') && strtolower(trim($headers['access-control-allow-credentials'][0] ?? '')) === 'true') {
            yield "cors-credentials-$origin";
        }
        foreach ($headers['set-cookie'] ?? [] as $cookie) {
            $parts = array_map(trim(...), explode(';', $cookie));
            $name = explode('=', $parts[0], 2)[0];
            if (preg_match(self::SESSION_COOKIE, $name) !== 1 || preg_match('/csrf|xsrf/i', $name) === 1 || preg_match(self::DELETING, $cookie) === 1) {
                continue;
            }
            $attributes = array_map(static fn (string $part): string => strtolower(explode('=', $part, 2)[0]), array_slice($parts, 1));
            if (!in_array('httponly', $attributes, true)) {
                yield "cookie-without-httponly:$name";
            }
            if ($https && !in_array('secure', $attributes, true)) {
                yield "cookie-without-secure:$name";
            }
        }
    }
}
