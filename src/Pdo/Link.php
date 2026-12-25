<?php

declare(strict_types=1);

namespace Wiqa\Pdo;

/** The connection a statement belongs to. Held weakly: a connection that waits for its own statements would never close. */
final class Link
{
    /** @var \WeakReference<\PDO> */
    private \WeakReference $pdo;

    public function __construct(\PDO $pdo)
    {
        $this->pdo = \WeakReference::create($pdo);
    }

    public function pdo(): ?\PDO
    {
        return $this->pdo->get();
    }
}
