<?php

declare(strict_types=1);

namespace Wiqa\Pdo;

/** Asks who owns a record, on the app's own connection and in its own transaction. */
final readonly class Question
{
    private const SAVEPOINT = 'wiqa_owner';

    public function __construct(private \PDO $pdo)
    {
    }

    /**
     * @param list<int|string> $values
     * @return list<array<string, mixed>>
     */
    public function __invoke(string $sql, array $values): array
    {
        // on PostgreSQL a question that fails would end the app's transaction with it
        $careful = $this->pdo->inTransaction() && $this->pdo->getAttribute(\PDO::ATTR_DRIVER_NAME) === 'pgsql';
        if (!$careful) {
            return $this->ask($sql, $values);
        }
        $this->pdo->exec('SAVEPOINT ' . self::SAVEPOINT);
        try {
            $rows = $this->ask($sql, $values);
        } catch (\Throwable $error) {
            $this->pdo->exec('ROLLBACK TO SAVEPOINT ' . self::SAVEPOINT);
            throw $error;
        }
        $this->pdo->exec('RELEASE SAVEPOINT ' . self::SAVEPOINT);
        return $rows;
    }

    /**
     * @param list<int|string> $values
     * @return list<array<string, mixed>>
     */
    private function ask(string $sql, array $values): array
    {
        $statement = $this->pdo->prepare($sql);
        if ($statement === false) {
            throw new \RuntimeException($this->pdo->errorInfo()[2] ?? 'cannot prepare');
        }
        foreach ($values as $i => $value) {
            $statement->bindValue($i + 1, $value, is_int($value) ? \PDO::PARAM_INT : \PDO::PARAM_STR);
        }
        if (!$statement->execute()) {
            throw new \RuntimeException($statement->errorInfo()[2] ?? 'cannot run');
        }
        return $statement->fetchAll(\PDO::FETCH_ASSOC);
    }
}
