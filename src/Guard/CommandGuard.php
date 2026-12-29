<?php

declare(strict_types=1);

namespace Wiqa\Guard;

use Wiqa\Engine\Shell;
use Wiqa\Finding;
use Wiqa\Visit;

/** Judges a command right before the server runs it. */
final class CommandGuard
{
    private const SHELLS = '/^(?:[a-z]*sh|busybox)(?:\.exe)?$/iD';
    private const WINDOWS_SHELL = '/^cmd(?:\.exe)?$/iD';

    /** @param string|array<mixed> $command a line for a shell, or a program and its arguments, which no shell reads */
    public static function check(string|array $command): void
    {
        Visit::judge('command', static function (Visit $visit) use ($command): void {
            $line = is_string($command) ? $command : self::lineInside($command);
            if ($line !== null) {
                self::line($visit, $line, is_string($command) ? PHP_OS_FAMILY === 'Windows' : preg_match(self::WINDOWS_SHELL, basename((string) reset($command))) === 1);
                return;
            }
            $finding = Shell::checkArguments(array_map(strval(...), array_values($command)), $visit->inputs()->strings());
            if ($finding !== null) {
                $visit->handle($finding);
            }
        });
    }

    private static function line(Visit $visit, string $line, bool $windows): void
    {
        // a new line with nothing after it starts no other command
        $finding = Shell::check(rtrim($line), $visit->inputs()->forShell(), $windows)
            ?? Shell::check($line, iterator_to_array($visit->inputs()->long(strlen($line)), false), $windows);
        if ($finding !== null && !$visit->handle($finding)) {
            return;
        }
        $stored = Shell::check($line, $visit->notSent($visit->stored->texts(strlen($line))), $windows);
        if ($stored !== null) {
            $visit->handle(new Finding('second-order-injection', $stored->location, $stored->kind));
        }
    }

    /**
     * ['sh', '-c', $line] runs a shell after all.
     *
     * @param array<mixed> $command
     */
    private static function lineInside(array $command): ?string
    {
        $argv = array_map(strval(...), array_values($command));
        $program = basename(strtr($argv[0] ?? '', '\\', '/'));
        $windows = preg_match(self::WINDOWS_SHELL, $program) === 1;
        if (!$windows && preg_match(self::SHELLS, $program) !== 1) {
            return null;
        }
        foreach ($argv as $i => $argument) {
            if ($i > 0 && preg_match($windows ? '~^/[ck]$~iD' : '/^-[a-z]*c$/D', $argument) === 1) {
                return $windows ? implode(' ', array_slice($argv, $i + 1)) : $argv[$i + 1] ?? null;
            }
        }
        return null;
    }
}
