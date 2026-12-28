<?php

declare(strict_types=1);

namespace Wiqa\Native;

use Wiqa\Guard\CommandGuard;
use Wiqa\Guard\DataGuard;
use Wiqa\Guard\HostGuard;
use Wiqa\Guard\PathGuard;
use Wiqa\Guard\SqlGuard;
use Wiqa\Guard\WeaknessGuard;

/** PHP's own functions that act on what they are given, and what each of their arguments has to be judged as. */
final class Calls
{
    /** They leave the headers of an answer in $http_response_header. */
    public const TELLS_HEADERS = ['fopen', 'file', 'file_get_contents', 'readfile', 'copy', 'file_put_contents'];
    private const COMMAND = 'command';
    /** A file, or an address where PHP opens one as a file. */
    private const FILE = 'file';
    private const HOST = 'host';
    private const MYSQL = 'mysql';
    private const PGSQL = 'pgsql';
    /** The number and the value of an option of curl. */
    private const OPTION = 'option';
    private const OPTIONS = 'options';
    /** What unserialize() makes objects of. */
    private const DATA = 'data';
    /** What is hashed, or signed with a key. */
    private const HASHED = 'hashed';
    private const SIGNED = 'signed';

    /** What to judge, by the place of the argument. */
    public const JUDGED = [
        'exec' => [self::COMMAND], 'shell_exec' => [self::COMMAND], 'system' => [self::COMMAND], 'passthru' => [self::COMMAND],
        'popen' => [self::COMMAND], 'proc_open' => [self::COMMAND],
        'fopen' => [self::FILE], 'file' => [self::FILE], 'file_get_contents' => [self::FILE], 'file_put_contents' => [self::FILE],
        'readfile' => [self::FILE], 'unlink' => [self::FILE], 'copy' => [self::FILE, self::FILE], 'rename' => [self::FILE, self::FILE],
        'mkdir' => [self::FILE], 'rmdir' => [self::FILE], 'scandir' => [self::FILE], 'opendir' => [self::FILE], 'gzopen' => [self::FILE],
        'readgzfile' => [self::FILE], 'gzfile' => [self::FILE], 'move_uploaded_file' => [1 => self::FILE], 'parse_ini_file' => [self::FILE],
        'highlight_file' => [self::FILE], 'show_source' => [self::FILE], 'simplexml_load_file' => [self::FILE], 'getimagesize' => [self::FILE],
        'get_headers' => [self::HOST], 'fsockopen' => [self::HOST], 'pfsockopen' => [self::HOST], 'stream_socket_client' => [self::HOST],
        'curl_init' => [self::HOST], 'curl_setopt' => [1 => self::OPTION], 'curl_setopt_array' => [1 => self::OPTIONS],
        'mysqli_query' => [1 => self::MYSQL], 'mysqli_real_query' => [1 => self::MYSQL], 'mysqli_multi_query' => [1 => self::MYSQL],
        'mysqli_prepare' => [1 => self::MYSQL], 'mysqli_execute_query' => [1 => self::MYSQL],
        'pg_query' => [self::PGSQL, self::PGSQL], 'pg_send_query' => [1 => self::PGSQL], 'pg_query_params' => [self::PGSQL, self::PGSQL],
        'pg_prepare' => [1 => self::PGSQL, 2 => self::PGSQL],
        'unserialize' => [self::DATA], 'md5' => [self::HASHED], 'sha1' => [self::HASHED], 'hash' => [1 => self::HASHED], 'hash_hmac' => [1 => self::SIGNED],
    ];

    /** @param array<int|string, mixed> $given the arguments, by place or by name */
    public static function judge(string $function, array $given): void
    {
        if (array_filter(array_keys($given), is_string(...)) !== []) {
            foreach ((new \ReflectionFunction($function))->getParameters() as $i => $one) {
                $given[$i] ??= $given[$one->getName()] ?? null;
            }
        }
        foreach (self::JUDGED[$function] as $place => $as) {
            $value = $given[$place] ?? null;
            if ($as === self::DATA) {
                DataGuard::check(self::text($value), $given[1] ?? null);
            } elseif ($as === self::HASHED) {
                WeaknessGuard::hash($function === 'hash' ? self::text($given[0] ?? null) : $function, self::text($value));
            } elseif ($as === self::SIGNED) {
                WeaknessGuard::signature(self::text($given[0] ?? null), self::text($value), self::text($given[2] ?? null));
            } elseif ($as === self::OPTION) {
                self::option($value, $given[$place + 1] ?? null);
            } elseif ($as === self::OPTIONS) {
                foreach (is_array($value) ? $value : [] as $option => $its) {
                    self::option($option, $its);
                }
            } elseif (is_string($value) || $value instanceof \Stringable || ($as === self::COMMAND && is_array($value) && $value !== [])) {
                self::one($as, is_array($value) ? array_values(array_map(strval(...), $value)) : (string) $value);
            }
        }
    }

    private static function text(mixed $value): string
    {
        return is_scalar($value) || $value instanceof \Stringable ? (string) $value : '';
    }

    /** @param string|list<string> $value */
    private static function one(string $as, string|array $value): void
    {
        match (true) {
            is_array($value), $as === self::COMMAND => CommandGuard::check($value),
            $as === self::HOST => self::address($value),
            $as === self::FILE => preg_match('~^\s*(?:https?|ftps?)://~i', $value) === 1 ? HostGuard::checkUrl($value) : PathGuard::check($value),
            default => SqlGuard::check($value, SqlGuard::dialect($as)),
        };
    }

    private static function option(mixed $option, mixed $value): void
    {
        if (defined('CURLOPT_URL') && $option === CURLOPT_URL && (is_string($value) || $value instanceof \Stringable)) {
            self::address((string) $value);
        }
    }

    /** curl and the sockets take a host without a scheme too. */
    private static function address(string $value): void
    {
        $value = trim($value);
        if (stripos($value, 'file:') === 0) {
            PathGuard::check($value);
            return;
        }
        $host = filter_var($value, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false ? $value : "[$value]";
        HostGuard::checkUrl(str_contains($value, '://') ? $value : "http://$host");
    }
}
