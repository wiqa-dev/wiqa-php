<?php

declare(strict_types=1);

namespace Wiqa\Symfony\Doctrine;

use Doctrine\DBAL\Driver\Middleware\AbstractStatementMiddleware;
use Doctrine\DBAL\ParameterType;

/** A statement of DBAL 3, which says whether a value was bound. */
final class OldStatement extends AbstractStatementMiddleware
{
    use Judged;

    public function bindValue($param, $value, $type = ParameterType::STRING): bool
    {
        $this->remember($param, $value);
        return parent::bindValue($param, $value, $type);
    }

    public function bindParam($param, &$variable, $type = ParameterType::STRING, $length = null): bool
    {
        $place = is_int($param) ? $param - 1 : $param;
        unset($this->bound[$place]);
        $this->bound[$place] = &$variable;
        return parent::bindParam($param, $variable, $type, $length);
    }
}
