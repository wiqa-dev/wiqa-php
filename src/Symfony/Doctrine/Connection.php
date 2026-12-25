<?php

declare(strict_types=1);

namespace Wiqa\Symfony\Doctrine;

use Doctrine\DBAL\Driver\Connection as DriverConnection;
use Doctrine\DBAL\Driver\Middleware\AbstractConnectionMiddleware;
use Doctrine\DBAL\Driver\Middleware\AbstractStatementMiddleware;
use Doctrine\DBAL\Driver\Result as DriverResult;
use Doctrine\DBAL\Driver\Statement as DriverStatement;
use Wiqa\Guard\DatabaseGuard;
use Wiqa\Visit;

/** Every statement is judged right before the server gets it. */
final class Connection extends AbstractConnectionMiddleware
{
    private readonly Question $question;

    public function __construct(DriverConnection $connection, private readonly string $server)
    {
        parent::__construct($connection);
        $this->question = new Question($connection, $server);
    }

    public function prepare(string $sql): DriverStatement
    {
        DatabaseGuard::statement($sql, $this->server);
        $class = method_exists(AbstractStatementMiddleware::class, 'bindParam') ? OldStatement::class : Statement::class;
        return new $class(parent::prepare($sql), $sql, $this->server, $this->question);
    }

    public function query(string $sql): DriverResult
    {
        $this->judge($sql);
        return self::read(parent::query($sql));
    }

    public function exec(string $sql): int
    {
        $this->judge($sql);
        return (int) parent::exec($sql);
    }

    /** @internal outside a request nothing is kept, so nothing is put in between */
    public static function read(DriverResult $result): DriverResult
    {
        return Visit::current() === null ? $result : new Result($result);
    }

    private function judge(string $sql): void
    {
        DatabaseGuard::statement($sql, $this->server);
        DatabaseGuard::values($sql, $this->server, [], $this->question);
    }
}
