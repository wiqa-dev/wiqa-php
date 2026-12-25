<?php

declare(strict_types=1);

namespace Wiqa\Laravel;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Wiqa\Answer;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Symfony\Exchange;
use Wiqa\Wiqa;

/** Judges the request before the app sees it, keeps what it sent while the app answers, and judges the answer. */
final class Protect
{
    public function __construct(private readonly Wiqa $wiqa)
    {
    }

    public function handle(Request $request, Closure $next): mixed
    {
        $visit = $this->wiqa->begin(static fn (): Facts => Exchange::facts($request));
        if ($visit === null) {
            return $next($request);
        }
        try {
            if ($visit->answer !== null) {
                return self::response($visit->answer);
            }
            $response = $next($request);
            $answer = $this->wiqa->finish($visit, Exchange::reply($response));
        } catch (Blocked $refusal) {
            $answer = $this->wiqa->refusal($refusal->finding, $visit);
        } finally {
            $visit->leave();
        }
        if ($answer !== null) {
            return self::response($answer);
        }
        $this->wiqa->harmless('stream', static fn () => Exchange::watchStream($response, $visit));
        return $response;
    }

    private static function response(Answer $answer): Response
    {
        return new Response($answer->body, $answer->status, $answer->headers);
    }
}
