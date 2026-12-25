<?php

declare(strict_types=1);

namespace Wiqa\Pdo;

/** PHP 8.4 and later. */
class Pgsql extends \Pdo\Pgsql
{
    use Guarded;
}
