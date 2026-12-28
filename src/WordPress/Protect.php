<?php

declare(strict_types=1);

namespace Wiqa\WordPress;

use Wiqa\Guard\HostGuard;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** Connects the plain PHP request guard to calls made through WordPress APIs. */
final class Protect
{
    /** @param array<string, mixed> $options */
    public static function start(array $options = []): void
    {
        $options['htmlFields'] = self::htmlFields($options['htmlFields'] ?? []);
        Wiqa::protect($options);
        add_filter('query', self::query(...), 10, 1);
        add_filter('pre_http_request', self::request(...), 10, 3);
        add_action('requests-requests.before_redirect', self::redirect(...), 10, 1);
        add_action('wp_login', self::login(...), 10, 2);
        add_action('wp_login_failed', self::loginFailed(...), 10, 1);
    }

    public static function query(string $sql): string
    {
        return Wiqa::sql($sql, 'mysql');
    }

    /** @param array<string, mixed> $args */
    public static function request(mixed $preempt, array $args, string $url): mixed
    {
        if ($preempt === false) {
            $place = HostGuard::checkUrl($url);
            if (Visit::current() !== null) {
                Visit::current()->calledOut = $place !== null;
            }
        }
        return $preempt;
    }

    public static function redirect(string $location): void
    {
        if (Visit::current()?->calledOut === true) {
            HostGuard::checkUrl($location, true);
        }
    }

    public static function login(mixed $login, mixed $user): void
    {
        Wiqa::signedIn(true);
    }

    public static function loginFailed(mixed $login): void
    {
        Wiqa::signedIn(false);
    }

    /**
     * WordPress accepts HTML in editor fields. Keep the exception on the current editor path and those fields alone.
     *
     * @param array<string, list<string>> $configured
     * @return array<string, list<string>>
     */
    private static function htmlFields(array $configured): array
    {
        $path = (string) preg_replace('~^[a-z][a-z0-9+.-]*://[^/]*~i', '', explode('?', (string) ($_SERVER['REQUEST_URI'] ?? '/'), 2)[0]);
        $editor = preg_match('~(?:^|/)wp-admin/(?:post|admin-ajax)\.php$|(?:^|/)wp-json/wp/v2/~', $path) === 1;
        $rest = $_GET['rest_route'] ?? null;
        if (!$editor && (preg_match('~(?:^|/)(?:index\.php)?$~', $path) !== 1 || !is_string($rest) || !str_starts_with($rest, '/wp/v2/'))) {
            return $configured;
        }
        $fields = ['content', 'post_content', 'excerpt', 'post_excerpt'];
        $configured[$path] = array_values(array_unique([...($configured[$path] ?? []), ...$fields]));
        return $configured;
    }
}
