<?php

declare(strict_types=1);

namespace Wiqa\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Wiqa\Facts;
use Wiqa\Guard\CommandGuard;
use Wiqa\Guard\PathGuard;
use Wiqa\Guard\SqlGuard;
use Wiqa\Guard\TemplateGuard;
use Wiqa\Visit;
use Wiqa\Wiqa;

/**
 * What people really type stands in an app's own statements by chance. None of it may be refused. The one
 * thing that is: a whole value that is a piece of the app's own raw SQL, letter for letter ("order by name").
 */
final class OrdinaryTest extends TestCase
{
    private const STATEMENTS = [
        "SELECT wp_posts.* FROM wp_posts WHERE 1=1  AND wp_posts.post_name = 'x' ORDER BY wp_posts.post_date DESC",
        "select id, name from products where id=5 and state = 'new' order by name limit 10",
        "SELECT * FROM products WHERE state = 'new' AND kind IN ('dogs','cats') AND gone IS NOT NULL ORDER BY id LIMIT 10 OFFSET 20",
        'INSERT INTO places (lat,lng) VALUES (30.04,31.23)',
        'INSERT INTO t (name,price) VALUES (?, ?)',
        'INSERT INTO t (name, price) SELECT name, price FROM old -- copied',
        "select count(*) as aggregate from `posts` where `tab` = 'all' and `id` = 5 and exists (select * from `users` where `posts`.`user_id` = `users`.`id`)",
        "UPDATE t SET note = '-', a = a - 1, b = coalesce(b, '') WHERE id = 5 OR id = 6",
        "select date_format(created_at, '%Y-%m') as month, sum(price * qty) from orders group by month having sum(price) > 100",
        "select * from people where name like '%new arrivals%' and (a = 1 or b = 2)",
    ];
    private const TEXTS = [
        'it is written as WHERE 1=1, then AND',
        "the 'new arrivals' section", "my dogs' toys", "I'm looking for 'dogs' and 'cats'", 'is not null', 'IS NULL', 'order by', 'Limit 1',
        'great shoes, limit 10', '30.04, 31.23', '<p>-</p>', '<b>new</b> - only today', 'a - b', 'x = 5', 
        '(a = 1 or b = 2)?', 'select a colour', 'please select from the list where possible', 'price > 100', '50% off - today only; hurry', "rock 'n' roll", 'AT&T',
        'C++ & C#', 'where is my order?', "it's on -- or off", 'count(*)', '2024-01-01', '#new', 'a/b', '/* css */', '``',
        "عايز 'dogs' لو سمحت؛ السعر 50%", 'https://shop.example/list?tab=all&id=5#top', 'x, y; z | w', 'tar -x', '--version', '-', '*', '.', '..', '/', '~', '%Y-%m',
    ];

    protected function tearDown(): void
    {
        Visit::end();
    }

    /** @return iterable<string, array{string}> */
    public static function texts(): iterable
    {
        foreach (self::TEXTS as $text) {
            yield $text => [$text];
        }
    }

    #[DataProvider('texts')]
    public function testItPassesWhereverTheAppUsesTheSameWords(string $text): void
    {
        $log = [];
        $wiqa = new Wiqa(['mode' => 'monitor'], static function (string $line) use (&$log): void {
            $log[] = $line;
        });
        $wiqa->begin(static fn (): Facts => new Facts(
            query: ['q' => $text],
            body: ['note' => $text],
            headers: ['referer' => 'https://shop.example/list?tab=all&id=5', 'user-agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)'],
        ));
        foreach (self::STATEMENTS as $sql) {
            foreach (['mysql', 'pgsql', 'sqlite'] as $driver) {
                SqlGuard::check($sql, SqlGuard::dialect($driver));
            }
        }
        foreach (["convert -resize 50x50 'a b.png' out.png", 'tar -xzf /var/x/new.tar.gz --strip 1', 'git log --format=%H -- a/b', 'ls -la /tmp | wc -l && echo done'] as $line) {
            CommandGuard::check($line);
        }
        CommandGuard::check(['convert', '-resize', '50x50', 'new.png', '--', 'out.png']);
        PathGuard::check('/var/www/app/storage/new/a/b.txt', 'C:\\app\\storage\\x.txt', 'views/home.php');
        TemplateGuard::check('<p>{{ $name }}</p> <a href="/list?tab=all&id=5">new - {{ $price > 100 ? "x" : "y" }}</a>', 'blade');
        self::assertSame([], array_map(static fn (string $line): string => explode(' | ', $line)[0], $log));
    }
}
