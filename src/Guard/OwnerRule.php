<?php

declare(strict_types=1);

namespace Wiqa\Guard;

/** Whose the records of one table are. */
final readonly class OwnerRule
{
    /** @param list<string> $keys columns besides id and its like that name one record */
    private function __construct(public string $table, public string $column, public ?\Closure $sharedIf, public bool $monitor, public array $keys)
    {
    }

    /** @param string $target a table, or the class of an Eloquent model */
    public static function for(string $target, string $column, ?\Closure $sharedIf, bool $monitor): self
    {
        $key = null;
        if (class_exists($target)) {
            $model = new $target();
            if (!method_exists($model, 'getTable') || !method_exists($model, 'getKeyName')) {
                throw new \InvalidArgumentException("ownedBy needs a table or an Eloquent model, got '$target'");
            }
            $target = $model->getConnection()->getTablePrefix() . $model->getTable();
            $key = $model->getKeyName();
        }
        $parts = explode('.', strtolower($target));
        $table = end($parts);
        $keys = array_values(array_filter([is_string($key) ? strtolower($key) : null, "{$table}_id", rtrim($table, 's') . '_id']));
        return new self($table, strtolower($column), $sharedIf, $monitor, $keys);
    }

    /** @param array<string, mixed> $record */
    public function isShared(array $record): bool
    {
        try {
            return $this->sharedIf !== null && ($this->sharedIf)($record);
        } catch (\Throwable) {
            return true; // a broken sharedIf must not block
        }
    }

    /** Under this name it is remembered that the table has no such column. */
    public function mark(): string
    {
        return "no column $this->table.$this->column";
    }
}
