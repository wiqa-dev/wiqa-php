<?php

declare(strict_types=1);

namespace Wiqa\Symfony\Doctrine;

use Doctrine\DBAL\Driver\Middleware\AbstractResultMiddleware;
use Wiqa\Guard\DatabaseGuard;

/** Keeps the texts that are read back. */
final class Result extends AbstractResultMiddleware
{
    /** @return list<mixed>|false */
    public function fetchNumeric(): array|false
    {
        return self::kept(parent::fetchNumeric());
    }

    /** @return array<string, mixed>|false */
    public function fetchAssociative(): array|false
    {
        return self::kept(parent::fetchAssociative());
    }

    public function fetchOne(): mixed
    {
        return self::kept(parent::fetchOne());
    }

    /** @return list<list<mixed>> */
    public function fetchAllNumeric(): array
    {
        return self::kept(parent::fetchAllNumeric());
    }

    /** @return list<array<string, mixed>> */
    public function fetchAllAssociative(): array
    {
        return self::kept(parent::fetchAllAssociative());
    }

    /** @return list<mixed> */
    public function fetchFirstColumn(): array
    {
        return self::kept(parent::fetchFirstColumn());
    }

    /**
     * @template T
     * @param T $rows
     * @return T
     */
    private static function kept(mixed $rows): mixed
    {
        DatabaseGuard::readBack($rows);
        return $rows;
    }
}
