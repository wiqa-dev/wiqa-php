<?php

declare(strict_types=1);

namespace Wiqa\WordPress {
    function add_filter(string $name, callable $callback, int $priority, int $arguments): void
    {
        $GLOBALS['wiqa_wp_filters'][$name] = [$callback, $priority, $arguments];
    }

    function add_action(string $name, callable $callback, int $priority, int $arguments): void
    {
        $GLOBALS['wiqa_wp_actions'][$name] = [$callback, $priority, $arguments];
    }
}

namespace Wiqa\Tests {
    use PHPUnit\Framework\TestCase;
    use Wiqa\Blocked;
    use Wiqa\Facts;
    use Wiqa\Plain\Page;
    use Wiqa\Visit;
    use Wiqa\Wiqa;
    use Wiqa\WordPress\Protect;

    final class WordPressTest extends TestCase
    {
        protected function tearDown(): void
        {
            Visit::end();
            unset($GLOBALS['wiqa_wp_filters'], $GLOBALS['wiqa_wp_actions']);
        }

        public function testRegistersWordPressHooks(): void
        {
            $_SERVER['REQUEST_URI'] = '/shop/';
            Protect::start();
            self::assertSame(['query', 'pre_http_request'], array_keys($GLOBALS['wiqa_wp_filters']));
            self::assertSame(['requests-requests.before_redirect', 'wp_login', 'wp_login_failed'], array_keys($GLOBALS['wiqa_wp_actions']));
            self::assertSame([10, 3], array_slice($GLOBALS['wiqa_wp_filters']['pre_http_request'], 1));
        }

        public function testQueryUsesMySqlAndMatchesWordPressEscapedVisitorInput(): void
        {
            $this->visit(new Facts(query: ['q' => "x' or 1=1 -- "]));
            self::assertSame("SELECT * FROM posts WHERE title = 'x\\' or 1=1 -- '", Protect::query("SELECT * FROM posts WHERE title = 'x\\' or 1=1 -- '"));
            $this->expectException(Blocked::class);
            Protect::query("SELECT * FROM posts WHERE title = 'x' or 1=1 -- '");
        }

        public function testPlainPageSnapshotKeepsInputBeforeMagicQuotes(): void
        {
            $beforeGet = $_GET;
            $beforePost = $_POST;
            $beforeUri = $_SERVER['REQUEST_URI'] ?? null;
            try {
                $_GET = ['q' => "x' or 1=1 -- "];
                $_POST = ['content' => "a'b"];
                $_SERVER['REQUEST_URI'] = '/wp-admin/post.php?q=x%27';
                $facts = (new \ReflectionMethod(Page::class, 'facts'))->invoke(null);
                $_GET = ['q' => addslashes($_GET['q'])];
                $_POST = ['content' => addslashes($_POST['content'])];
                self::assertSame("x' or 1=1 -- ", $facts->query['q']);
                self::assertSame("a'b", $facts->body['content']);
            } finally {
                $_GET = $beforeGet;
                $_POST = $beforePost;
                if ($beforeUri === null) {
                    unset($_SERVER['REQUEST_URI']);
                } else {
                    $_SERVER['REQUEST_URI'] = $beforeUri;
                }
            }
        }

        public function testDangerousQueryIsStoppedBeforeWpdbRunsIt(): void
        {
            $this->visit(new Facts(query: ['id' => '1 or 1=1']));
            $this->expectException(Blocked::class);
            Protect::query('SELECT * FROM posts WHERE id = 1 or 1=1');
        }

        public function testHttpPreemptionAndRefusal(): void
        {
            $this->visit(new Facts(query: ['target' => 'http://127.0.0.1/private']));
            $preempt = (object) ['already' => 'answered'];
            self::assertSame($preempt, Protect::request($preempt, [], 'http://127.0.0.1/private'));
            self::assertFalse(Protect::request(false, [], 'https://example.org/'));
            $this->expectException(Blocked::class);
            Protect::request(false, [], 'http://127.0.0.1/private');
        }

        public function testRedirectAfterVisitorSelectedDestinationIsRefused(): void
        {
            $this->visit(new Facts(query: ['target' => 'http://8.8.8.8/start']));
            Protect::request(false, [], 'http://8.8.8.8/start');
            self::assertTrue(Visit::current()?->calledOut);
            $this->expectException(Blocked::class);
            Protect::redirect('http://127.0.0.1/private');
        }

        public function testCoreRedirectWithoutVisitorSelectedDestinationPasses(): void
        {
            $this->visit(new Facts());
            Protect::request(false, [], 'https://example.org/start');
            Protect::redirect('http://127.0.0.1/private');
            self::assertFalse(Visit::current()?->calledOut);
        }

        public function testLoginActionsTellTheVisit(): void
        {
            $visit = $this->visit(new Facts());
            Protect::login('alice', new \stdClass());
            self::assertTrue($visit->signedIn);
            Protect::loginFailed('alice');
            self::assertFalse($visit->signedIn);
        }

        public function testEditorHtmlExceptionIsLimitedToContentAndKeepsSqlGuard(): void
        {
            $_SERVER['REQUEST_URI'] = '/wp-admin/post.php';
            Protect::start(['mode' => 'block']);
            $fields = (new \ReflectionMethod(Protect::class, 'htmlFields'))->invoke(null, []);
            $wiqa = new Wiqa(['mode' => 'block', 'htmlFields' => $fields]);
            $visit = $wiqa->begin(static fn (): Facts => new Facts(path: '/wp-admin/post.php', body: ['post_content' => '<script>alert(1)</script>']));
            self::assertNotNull($visit);
            self::assertNull($visit->answer);
            $this->expectException(Blocked::class);
            $visit->add('1 or 1=1');
            Protect::query('SELECT * FROM posts WHERE id = 1 or 1=1');
        }

        public function testHtmlElsewhereAndOtherFieldsStillRefused(): void
        {
            foreach (['/other' => 'post_content', '/wp-admin/post.php' => 'title'] as $path => $field) {
                $_SERVER['REQUEST_URI'] = '/wp-admin/post.php';
                $fields = (new \ReflectionMethod(Protect::class, 'htmlFields'))->invoke(null, []);
                $wiqa = new Wiqa(['mode' => 'block', 'htmlFields' => $fields]);
                $visit = $wiqa->begin(static fn (): Facts => new Facts(path: $path, body: [$field => '<script>alert(1)</script>']));
                self::assertSame('xss', $visit?->answer?->body !== null ? json_decode($visit->answer->body, true)['kind'] : null);
            }
        }

        public function testRestAndAjaxContentPathsAreCovered(): void
        {
            foreach (['/wp-admin/admin-ajax.php', '/wp-json/wp/v2/posts/42'] as $path) {
                $_SERVER['REQUEST_URI'] = $path;
                $fields = (new \ReflectionMethod(Protect::class, 'htmlFields'))->invoke(null, []);
                $wiqa = new Wiqa(['mode' => 'block', 'htmlFields' => $fields]);
                $visit = $wiqa->begin(static fn (): Facts => new Facts(path: $path, body: ['content' => '<script>alert(1)</script>']));
                self::assertNull($visit?->answer);
                Visit::end();
            }
        }

        public function testRestRouteQueryFormOnlyExceptsThatRequest(): void
        {
            $before = $_GET;
            try {
                $_SERVER['REQUEST_URI'] = '/index.php?rest_route=%2Fwp%2Fv2%2Fposts%2F42';
                $_GET = ['rest_route' => '/wp/v2/posts/42'];
                $fields = (new \ReflectionMethod(Protect::class, 'htmlFields'))->invoke(null, []);
                self::assertSame(['content', 'post_content', 'excerpt', 'post_excerpt'], $fields['/index.php']);
                $_GET = [];
                self::assertSame([], (new \ReflectionMethod(Protect::class, 'htmlFields'))->invoke(null, []));
            } finally {
                $_GET = $before;
            }
        }

        private function visit(Facts $facts): Visit
        {
            return (new Wiqa(['mode' => 'block']))->begin(static fn (): Facts => $facts);
        }
    }
}
