<?php

declare(strict_types=1);

namespace Wiqa\Symfony\Doctrine;

use Doctrine\DBAL\Driver\Result as DriverResult;
use Doctrine\DBAL\Driver\Statement as DriverStatement;
use Wiqa\Guard\DatabaseGuard;

/** Knows what is bound to it, which is judged when it runs. */
trait Judged
{
    /** @var array<int|string, mixed> by place from 0, or by name */
    private array $bound = [];

    public function __construct(DriverStatement $statement, private readonly string $sql, private readonly string $server, private readonly Question $question)
    {
        parent::__construct($statement);
    }

    public function execute($params = null): DriverResult
    {
        DatabaseGuard::values($this->sql, $this->server, $params ?? $this->bound, $this->question);
        return Connection::read($params === null ? parent::execute() : parent::execute($params));
    }

    private function remember(int|string $param, mixed $value): void
    {
        $place = is_int($param) ? $param - 1 : $param;
        unset($this->bound[$place]);
        $this->bound[$place] = $value;
    }
}
