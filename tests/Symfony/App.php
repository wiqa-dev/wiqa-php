<?php

declare(strict_types=1);

namespace Wiqa\Tests\Symfony;

use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Http\Event\LoginFailureEvent;
use Wiqa\Symfony\WiqaBundle;
use Wiqa\Wiqa;

final class App extends Kernel
{
    use MicroKernelTrait;

    public function __construct(string $mode, private readonly string $dir)
    {
        parent::__construct($mode, false);
    }

    public function registerBundles(): iterable
    {
        return [new FrameworkBundle(), new TwigBundle(), new WiqaBundle()];
    }

    /** @return list<string> */
    public function getAllowedEnvs(): array
    {
        return ['monitor', 'block'];
    }

    public function getProjectDir(): string
    {
        return $this->dir;
    }

    public function getCacheDir(): string
    {
        return "$this->dir/cache/$this->environment";
    }

    public function getLogDir(): string
    {
        return "$this->dir/log";
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', [
            'secret' => 'only for tests', 'http_method_override' => false, 'php_errors' => ['log' => false],
            'http_client' => ['default_options' => ['max_redirects' => 3], 'scoped_clients' => ['mine.client' => ['base_uri' => 'http://127.0.0.1:9/']]],
        ]);
        $container->extension('twig', ['default_path' => $this->dir]);
        $container->extension('wiqa', [
            'mode' => $this->environment, 'loginLimit' => 2, 'stateDir' => "$this->dir/state", 'banAfter' => 0, 'paths' => ['/watched' => 'monitor'],
        ]);
        $container->services()->alias('test.client', 'http_client')->public();
        $container->services()->alias('test.twig', 'twig')->public();
        $container->services()->alias('test.mine', 'mine.client')->public();
        $container->services()->alias('test.dispatcher', 'event_dispatcher')->public();
        $container->services()->set('logger', \Psr\Log\NullLogger::class);
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        foreach (['raw' => '/raw', 'raw2' => '/watched', 'twig' => '/twig', 'stream' => '/stream', 'inner' => '/inner', 'fetch' => '/fetch', 'login' => '/login', 'go' => '/go'] as $name => $path) {
            $routes->add($name, $path)->controller([$this, rtrim($name, '2')]);
        }
    }

    public static function sql(string $value): string
    {
        return Wiqa::sql("select note from notes where note = '$value'");
    }

    public function raw(Request $request): Response
    {
        return new Response(self::sql((string) $request->query->get('q')));
    }

    public function twig(Request $request): Response
    {
        return new Response($this->getContainer()->get('test.twig')->createTemplate("Hello {$request->query->get('q')}")->render());
    }

    public function stream(Request $request): Response
    {
        return new StreamedResponse(static function () use ($request): void {
            echo self::sql((string) $request->query->get('q'));
        });
    }

    public function inner(Request $request): Response
    {
        return $this->getContainer()->get('http_kernel')->handle(Request::create('/raw?q=' . rawurlencode((string) $request->query->get('q'))), HttpKernelInterface::SUB_REQUEST);
    }

    public function fetch(Request $request): Response
    {
        $client = $this->getContainer()->get($request->query->get('client', 'test.client'));
        return new Response($client->request('GET', (string) $request->query->get('q'))->getContent());
    }

    public function login(): Response
    {
        $this->getContainer()->get('test.dispatcher')->dispatch(new \stdClass(), LoginFailureEvent::class);
        return new Response('', 302, ['Location' => '/login']);
    }

    public function go(Request $request): Response
    {
        return new Response('', 302, ['Location' => (string) $request->query->get('q')]);
    }
}
