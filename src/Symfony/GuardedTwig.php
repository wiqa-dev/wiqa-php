<?php

declare(strict_types=1);

namespace Wiqa\Symfony;

use Twig\Environment;
use Twig\TemplateWrapper;
use Wiqa\Guard\TemplateGuard;

/** Twig, with a look at each template that is made out of a text while the app runs. */
class GuardedTwig extends Environment
{
    public function createTemplate(string $template, ?string $name = null): TemplateWrapper
    {
        TemplateGuard::check($template, 'jinja');
        return parent::createTemplate($template, $name);
    }
}
