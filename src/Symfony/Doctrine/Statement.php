<?php

declare(strict_types=1);

namespace Wiqa\Symfony\Doctrine;

use Doctrine\DBAL\Driver\Middleware\AbstractStatementMiddleware;
use Doctrine\DBAL\ParameterType;

/** A statement of DBAL 4. */
final class Statement extends AbstractStatementMiddleware
{
    use Judged;

    public function bindValue($param, $value, $type = ParameterType::STRING): void
    {
        $this->remember($param, $value);
        parent::bindValue($param, $value, $type);
    }
}
