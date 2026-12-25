<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Engine\Template;
use Wiqa\Visit;

/** Judges a template that is made while the app runs, right before it is compiled: Blade::render("Hello $name"). */
final class TemplateGuard
{
    /** @param string $syntax blade, or jinja for Twig */
    public static function check(string $source, string $syntax): void
    {
        Visit::judge('template', static function (Visit $visit) use ($source, $syntax): void {
            $finding = Template::check($source, $visit->inputs()->strings(), $syntax);
            if ($finding !== null) {
                $visit->handle($finding);
            }
        });
    }
}
