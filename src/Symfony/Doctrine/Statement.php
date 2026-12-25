<?php

declare(strict_types=1);

namespace Wiqa\Symfony\Doctrine;

use Doctrine\DBAL\Driver\Middleware\AbstractStatementMiddleware;
use Doctrine\DBAL\Driver\Result as DriverResult;
use Doctrine\DBAL\Driver\Statement as DriverStatement;
use Doctrine\DBAL\ParameterType;
use Wiqa\Guard\DatabaseGuard;

/** Knows what is bound to it, which is judged when it runs. The signatures fit DBAL 3 and 4. */
final class Statement extends AbstractStatementMiddleware
{
    /** @var array<int|string, mixed> by place from 0, or by name */
    private array $bound = [];

    public function __construct(DriverStatement $statement, private readonly string $sql, private readonly string $server, private readonly Question $question)
    {
        parent::__construct($statement);
    }

    public function bindValue($param, $value, $type = ParameterType::STRING): void
    {
        $place = is_int($param) ? $param - 1 : $param;
        unset($this->bound[$place]);
        $this->bound[$place] = $value;
        parent::bindValue($param, $value, $type);
    }

    /** DBAL 3 */
    public function bindParam($param, &$variable, $type = ParameterType::STRING, $length = null): bool
    {
        $place = is_int($param) ? $param - 1 : $param;
        unset($this->bound[$place]);
        $this->bound[$place] = &$variable;
        return parent::bindParam($param, $variable, $type, $length);
    }

    public function execute($params = null): DriverResult
    {
        DatabaseGuard::values($this->sql, $this->server, $params ?? $this->bound, $this->question);
        return Connection::read($params === null ? parent::execute() : parent::execute($params));
    }
}
