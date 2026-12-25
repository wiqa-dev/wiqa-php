<?php

declare(strict_types=1);

namespace Wiqa\Symfony\Doctrine;

use Doctrine\DBAL\Driver\Connection;
use Doctrine\DBAL\ParameterType;

/** Asks who owns a record, on the app's own connection and in its own transaction. */
final readonly class Question
{
    private const SAVEPOINT = 'wiqa_owner';

    public function __construct(private Connection $connection, private string $server)
    {
    }

    /**
     * @param list<int|string> $values
     * @return list<array<string, mixed>>
     */
    public function __invoke(string $sql, array $values): array
    {
        if (!$this->isInTransaction()) {
            return $this->ask($sql, $values);
        }
        // on PostgreSQL a question that fails would end the app's transaction with it
        $this->connection->exec('SAVEPOINT ' . self::SAVEPOINT);
        try {
            $rows = $this->ask($sql, $values);
        } catch (\Throwable $error) {
            $this->connection->exec('ROLLBACK TO SAVEPOINT ' . self::SAVEPOINT);
            throw $error;
        }
        $this->connection->exec('RELEASE SAVEPOINT ' . self::SAVEPOINT);
        return $rows;
    }

    private function isInTransaction(): bool
    {
        if ($this->server !== 'pgsql') {
            return false;
        }
        $native = $this->connection->getNativeConnection();
        if ($native instanceof \PDO) {
            return $native->inTransaction();
        }
        // DBAL leaves the end of its last answer unread, and until then the connection only says that it is busy
        while (pg_transaction_status($native) === PGSQL_TRANSACTION_ACTIVE && pg_get_result($native) !== false) {
            continue;
        }
        return pg_transaction_status($native) === PGSQL_TRANSACTION_INTRANS;
    }

    /**
     * @param list<int|string> $values
     * @return list<array<string, mixed>>
     */
    private function ask(string $sql, array $values): array
    {
        $statement = $this->connection->prepare($sql);
        foreach ($values as $i => $value) {
            $statement->bindValue($i + 1, $value, is_int($value) ? ParameterType::INTEGER : ParameterType::STRING);
        }
        return $statement->execute()->fetchAllAssociative();
    }
}
