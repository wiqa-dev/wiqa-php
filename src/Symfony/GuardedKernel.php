<?php

declare(strict_types=1);

namespace Wiqa\Symfony;

use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\HttpKernelInterface;
use Symfony\Component\HttpKernel\TerminableInterface;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** Judges the request before any listener of the app sees it, keeps what it sent while the app answers, and judges the answer. */
final class GuardedKernel implements HttpKernelInterface, TerminableInterface
{
    public function __construct(private readonly HttpKernelInterface $kernel, private readonly Wiqa $wiqa)
    {
    }

    public function handle(Request $request, int $type = self::MAIN_REQUEST, bool $catch = true): Response
    {
        $visit = $this->wiqa->begin(static fn (): Facts => Exchange::facts($request));
        if ($visit === null) {
            return $this->kernel->handle($request, $type, $catch);
        }
        try {
            if ($visit->answer !== null) {
                return Exchange::response($visit->answer)->prepare($request);
            }
            $response = $this->kernel->handle($request, $type, $catch);
            $answer = $this->wiqa->finish($visit, Exchange::reply($response));
        } catch (Blocked $refusal) {
            $answer = $this->wiqa->refusal($refusal->finding, $visit);
        } finally {
            $visit->leave();
        }
        if ($answer !== null) {
            return Exchange::response($answer)->prepare($request);
        }
        $this->wiqa->harmless('stream', static fn () => Exchange::watchStream($response, $visit));
        return $response;
    }

    /** What the app does after the answer is sent is judged too. */
    public function terminate(Request $request, Response $response): void
    {
        $end = Visit::closing();
        try {
            if ($this->kernel instanceof TerminableInterface) {
                $this->kernel->terminate($request, $response);
            }
        } finally {
            $end === null ?: $end();
        }
    }
}
