<?php

declare(strict_types=1);

namespace Wiqa\Symfony;

use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;
use Wiqa\Symfony\Doctrine\Middleware;
use Wiqa\Wiqa;

/**
 * config/bundles.php: Wiqa\Symfony\WiqaBundle::class => ['all' => true]
 * config/packages/wiqa.yaml: wiqa: { mode: block }
 */
final class WiqaBundle extends AbstractBundle
{
    /** Before other decorators, so that what they do is watched too. */
    private const OUTERMOST = -1_000;

    protected string $extensionAlias = 'wiqa';

    public function configure(DefinitionConfigurator $definition): void
    {
        // Wiqa itself says what is wrong in its settings, and in the same words everywhere
        $definition->rootNode()->ignoreExtraKeys(false);
    }

    /** @param array<string, mixed> $config */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $builder->setDefinition(Wiqa::class, (new Definition(Wiqa::class, [
            $config + ['stateDir' => '%kernel.project_dir%/var/wiqa'],
            new Reference('logger', ContainerBuilder::NULL_ON_INVALID_REFERENCE),
        ]))->setFactory([self::class, 'wiqa'])->setPublic(true));
        $builder->setDefinition('wiqa.kernel', (new Definition(GuardedKernel::class, [new Reference('wiqa.kernel.inner'), new Reference(Wiqa::class)]))
            ->setDecoratedService('http_kernel', null, self::OUTERMOST));
        $builder->setDefinition('wiqa.logins', (new Definition(Logins::class))->addTag('kernel.event_subscriber'));
        if (interface_exists(\Doctrine\DBAL\Driver\Middleware::class)) {
            $builder->setDefinition('wiqa.doctrine', (new Definition(Middleware::class))->addTag('doctrine.middleware'));
        }
    }

    public function build(ContainerBuilder $container): void
    {
        $container->addCompilerPass(new Hooks());
    }

    /**
     * @param array<string, mixed> $options
     * @internal
     */
    public static function wiqa(array $options, ?\Psr\Log\LoggerInterface $log): Wiqa
    {
        return new Wiqa($options, $log === null ? null : static fn (string $line) => $log->warning($line));
    }
}
