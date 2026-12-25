<?php

declare(strict_types=1);

namespace Wiqa\Report;

/** The command "vendor/bin/wiqa report FILE". */
final class Command
{
    private const MONTH = '/^\d{4}-(0[1-9]|1[0-2])$/D';
    private const WRONG = 2;
    private const OPTIONS = ['--month' => 'month', '--site' => 'site', '-o' => 'output', '--output' => 'output'];
    private const USAGE = <<<'TEXT'
usage: vendor/bin/wiqa report EVENTS_FILE [--month YYYY-MM] [--site NAME] [-o OUTPUT]

Makes the Arabic monthly report from the events file the app writes (eventsFile option).
  --month   YYYY-MM (default: this month)
  --site    site name shown in the report (default: موقعك)
  -o        output file (default: wiqa-report.html)
TEXT;

    /**
     * @param list<string> $arguments
     * @param resource|null $out
     * @param resource|null $err
     * @return int the exit code
     */
    public static function run(array $arguments, mixed $out = null, mixed $err = null): int
    {
        $out ??= STDOUT;
        $err ??= STDERR;
        if (array_intersect(['-h', '--help'], $arguments) !== []) {
            fwrite($out, self::USAGE . "\n");
            return 0;
        }
        try {
            $asked = self::read($arguments);
            $summary = Summary::of($asked['events'], $asked['month']);
            if (@file_put_contents($asked['output'], Page::render($summary, $asked['site'])) === false) {
                throw new \RuntimeException("cannot write {$asked['output']}");
            }
        } catch (\InvalidArgumentException $error) {
            fwrite($err, $error->getMessage() . "\n" . self::USAGE . "\n");
            return self::WRONG;
        } catch (\RuntimeException $error) {
            fwrite($err, $error->getMessage() . "\n");
            return self::WRONG;
        }
        fwrite($out, "{$asked['output']}: $summary->attacks attempts, $summary->blocked blocked\n");
        return 0;
    }

    /**
     * @param list<string> $arguments
     * @return array{events: string, month: string, site: string, output: string}
     */
    private static function read(array $arguments): array
    {
        if (array_shift($arguments) !== 'report') {
            throw new \InvalidArgumentException('the one command there is: report');
        }
        $asked = ['events' => null, 'month' => date('Y-m'), 'site' => 'موقعك', 'output' => 'wiqa-report.html'];
        while (($argument = array_shift($arguments)) !== null) {
            if (isset(self::OPTIONS[$argument])) {
                $asked[self::OPTIONS[$argument]] = array_shift($arguments) ?? throw new \InvalidArgumentException("$argument needs a value");
            } elseif (str_starts_with($argument, '-') || $asked['events'] !== null) {
                throw new \InvalidArgumentException("what is $argument?");
            } else {
                $asked['events'] = $argument;
            }
        }
        if ($asked['events'] === null) {
            throw new \InvalidArgumentException('which events file?');
        }
        if (preg_match(self::MONTH, $asked['month']) !== 1) {
            throw new \InvalidArgumentException('--month must look like 2026-12');
        }
        if (!is_file($asked['events'])) {
            throw new \RuntimeException("no events file at {$asked['events']}");
        }
        return $asked;
    }
}
