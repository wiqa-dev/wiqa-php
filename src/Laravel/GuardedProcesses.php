<?php

declare(strict_types=1);

namespace Wiqa\Laravel;

use Illuminate\Process\Factory;
use Illuminate\Process\PendingProcess;
use Wiqa\Guard\CommandGuard;

/** Process::run() and its like, judged right before they start. */
final class GuardedProcesses extends Factory
{
    public function newPendingProcess()
    {
        $process = new class ($this) extends PendingProcess {
            protected function toSymfonyProcess(array|string|null $command)
            {
                $run = $command ?? $this->command;
                CommandGuard::check(is_string($run) ? $run : (array) $run);
                return parent::toSymfonyProcess($command);
            }
        };
        return $process->withFakeHandlers($this->fakeHandlers);
    }
}
