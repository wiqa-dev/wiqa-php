<?php

declare(strict_types=1);

namespace Wiqa\Symfony;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\Security\Http\Event\LoginFailureEvent;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;
use Wiqa\Wiqa;

/** A login that fails answers 302 like one that works: the security bundle says which it was. */
final class Logins implements EventSubscriberInterface
{
    public static function getSubscribedEvents(): array
    {
        return [LoginFailureEvent::class => 'failed', LoginSuccessEvent::class => 'worked'];
    }

    public function failed(): void
    {
        Wiqa::signedIn(false);
    }

    public function worked(): void
    {
        Wiqa::signedIn(true);
    }
}
