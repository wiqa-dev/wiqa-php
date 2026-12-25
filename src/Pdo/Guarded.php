<?php

declare(strict_types=1);

namespace Wiqa\Pdo;

use PDOStatement;
use Wiqa\Guard\DatabaseGuard;
use Wiqa\Visit;

/** What a guarded connection does besides being a PDO: every statement is judged right before the server gets it. */
trait Guarded
{
    /** @param array<int, mixed>|null $options */
    public function __construct(string $dsn, ?string $username = null, #[\SensitiveParameter] ?string $password = null, ?array $options = null)
    {
        parent::__construct($dsn, $username, $password, $options);
        // PDO refuses this on a persistent connection, where each statement is given its class, and an app's own class is not replaced
        if (!$this->getAttribute(\PDO::ATTR_PERSISTENT) && !isset($options[\PDO::ATTR_STATEMENT_CLASS])) {
            $this->setAttribute(\PDO::ATTR_STATEMENT_CLASS, [Statement::class, [new Link($this)]]);
        }
    }

    /**
     * PDO's own (PHP 8.4) makes a connection without asking the constructor.
     *
     * @param array<int, mixed>|null $options
     */
    public static function connect(string $dsn, ?string $username = null, #[\SensitiveParameter] ?string $password = null, ?array $options = null): static
    {
        return new static($dsn, $username, $password, $options);
    }

    /** @param array<int, mixed> $options */
    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        DatabaseGuard::statement($query, $this->driver());
        if ($this->getAttribute(\PDO::ATTR_PERSISTENT)) {
            $options += [\PDO::ATTR_STATEMENT_CLASS => [Statement::class, [new Link($this)]]];
        }
        return parent::prepare($query, $options);
    }

    public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
    {
        $this->judge($query);
        return $fetchMode === null ? parent::query($query) : parent::query($query, $fetchMode, ...$fetchModeArgs);
    }

    public function exec(string $statement): int|false
    {
        $this->judge($statement);
        return parent::exec($statement);
    }

    private function judge(string $sql): void
    {
        DatabaseGuard::statement($sql, $this->driver());
        DatabaseGuard::values($sql, $this->driver(), [], new Question($this));
        if (($visit = Visit::current()) !== null) {
            $visit->announced = null;
        }
    }

    private function driver(): string
    {
        return (string) $this->getAttribute(\PDO::ATTR_DRIVER_NAME);
    }
}
