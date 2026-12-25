<?php

declare(strict_types=1);

namespace Wiqa\Laravel;

use Wiqa\Pdo\Pdo;

/** One of Laravel's connectors that opens Wiqa's PDO, so that DB::getPdo()->query() is judged too. */
trait GuardedConnector
{
    protected function createPdoConnection($dsn, $username, #[\SensitiveParameter] $password, $options)
    {
        return Pdo::open($dsn, $username, $password, $options);
    }
}
