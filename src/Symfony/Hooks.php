<?php

declare(strict_types=1);

namespace Wiqa\Symfony;

use Symfony\Component\DependencyInjection\Compiler\CompilerPassInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Twig\Environment;

/** Puts the guards at the services that reach outside the app. What the app made its own class for is left alone. */
final class Hooks implements CompilerPassInterface
{
    private const TRANSPORT = 'http_client.transport';

    public function process(ContainerBuilder $container): void
    {
        if ($container->hasDefinition('twig') && $container->getDefinition('twig')->getClass() === Environment::class) {
            $container->getDefinition('twig')->setClass(GuardedTwig::class);
        }
        if ($container->hasDefinition(self::TRANSPORT)) {
            // http_client and every client with a scope send through this one
            $settings = $container->getDefinition(self::TRANSPORT)->getArguments()[0] ?? [];
            $container->setDefinition('wiqa.http', (new Definition(GuardedClient::class, [
                new Reference('wiqa.http.inner'),
                is_array($settings) ? $settings['max_redirects'] ?? GuardedClient::MOST_REDIRECTS : GuardedClient::MOST_REDIRECTS,
            ]))->setDecoratedService(self::TRANSPORT)->addTag('kernel.reset', ['method' => 'reset', 'on_invalid' => 'ignore']));
        }
    }
}
