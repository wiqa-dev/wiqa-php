<?php

declare(strict_types=1);

namespace Wiqa\Pdo;

use PDO as BasePdo;
use Wiqa\Guard\DatabaseGuard;
use Wiqa\Visit;

/** Knows what is bound to it, which is judged when it runs, and keeps the texts that are read back. */
class Statement extends \PDOStatement
{
    /** @var array<int|string, mixed> by place from 1, or by name */
    private array $bound = [];
    /** @var array<int|string, mixed> variables the app's rows are written into */
    private array $columns = [];

    protected function __construct(private readonly Link $link)
    {
    }

    public function bindValue(string|int $param, mixed $value, int $type = BasePdo::PARAM_STR): bool
    {
        unset($this->bound[$param]);
        $this->bound[$param] = $value;
        return parent::bindValue($param, $value, $type);
    }

    public function bindParam(string|int $param, mixed &$var, int $type = BasePdo::PARAM_STR, int $maxLength = 0, mixed $driverOptions = null): bool
    {
        unset($this->bound[$param]);
        $this->bound[$param] = &$var;
        return parent::bindParam($param, $var, $type, $maxLength, $driverOptions);
    }

    public function bindColumn(string|int $column, mixed &$var, int $type = BasePdo::PARAM_STR, int $maxLength = 0, mixed $driverOptions = null): bool
    {
        $this->columns[$column] = &$var;
        return parent::bindColumn($column, $var, $type, $maxLength, $driverOptions);
    }

    /** @param array<int|string, mixed>|null $params */
    public function execute(?array $params = null): bool
    {
        $visit = Visit::current();
        if ($visit !== null) {
            if ($visit->announced !== $this->queryString) {
                $this->judge($params);
            }
            $visit->announced = null;
        }
        return $params === null ? parent::execute() : parent::execute($params);
    }

    public function fetch(int $mode = BasePdo::FETCH_DEFAULT, int $cursorOrientation = BasePdo::FETCH_ORI_NEXT, int $cursorOffset = 0): mixed
    {
        return $this->kept(parent::fetch($mode, $cursorOrientation, $cursorOffset));
    }

    /** @return array<mixed> */
    public function fetchAll(int $mode = BasePdo::FETCH_DEFAULT, mixed ...$args): array
    {
        return $this->kept(parent::fetchAll($mode, ...$args));
    }

    public function fetchColumn(int $column = 0): mixed
    {
        return $this->kept(parent::fetchColumn($column));
    }

    /** @param array<mixed> $constructorArgs */
    public function fetchObject(?string $class = 'stdClass', array $constructorArgs = []): object|false
    {
        return $this->kept(parent::fetchObject($class, $constructorArgs));
    }

    public function getIterator(): \Iterator
    {
        foreach (parent::getIterator() as $key => $row) {
            yield $key => $this->kept($row);
        }
    }

    /** @param array<int|string, mixed>|null $params */
    private function judge(?array $params): void
    {
        $pdo = $this->link->pdo();
        if ($pdo === null) {
            return;
        }
        $values = [];
        foreach ($params ?? $this->bound as $place => $value) {
            $values[is_int($place) && $params === null ? $place - 1 : $place] = $value;
        }
        DatabaseGuard::values($this->queryString, (string) $pdo->getAttribute(BasePdo::ATTR_DRIVER_NAME), $values, new Question($pdo));
    }

    /**
     * @template T
     * @param T $rows
     * @return T
     */
    private function kept(mixed $rows): mixed
    {
        if ($rows !== false && $rows !== null) {
            $rows === true ? DatabaseGuard::readBack($this->columns, true) : DatabaseGuard::readBack($rows);
        }
        return $rows;
    }
}
