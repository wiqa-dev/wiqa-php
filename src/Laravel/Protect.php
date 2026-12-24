<?php

declare(strict_types=1);

namespace Wiqa\Laravel;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Finding;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** Keeps what the request sent while the app answers it, and answers 403 when a dangerous call was stopped. */
final class Protect
{
    private const MOST_BODY = 8_000_000;

    public function __construct(private readonly Wiqa $wiqa)
    {
    }

    public function handle(Request $request, Closure $next): mixed
    {
        $visit = $this->wiqa->begin(static fn (): Facts => self::facts($request));
        if ($visit === null) {
            return $next($request);
        }
        try {
            $response = $next($request);
        } catch (Blocked $refusal) {
            return $this->refuse($refusal->finding, $visit);
        } finally {
            $visit->leave();
        }
        // the app may have caught the refusal and answered 200 or 500
        if ($visit->blocked() !== null) {
            return $this->refuse($visit->blocked(), $visit);
        }
        if ($response instanceof StreamedResponse) {
            $this->wiqa->harmless('stream', static fn () => self::watchStream($response, $visit));
        }
        return $response;
    }

    /** Its content is made while it is sent, after the middleware is done. */
    private static function watchStream(StreamedResponse $response, Visit $visit): void
    {
        $callback = method_exists($response, 'getCallback') ? $response->getCallback() : null;
        if ($callback !== null) {
            $response->setCallback(static fn (): mixed => $visit->within($callback));
        }
    }

    private function refuse(Finding $finding, Visit $visit): Response
    {
        $answer = $this->wiqa->refusal($finding, $visit);
        return new Response($answer->body, $answer->status, $answer->headers);
    }

    private static function facts(Request $request): Facts
    {
        $headers = [];
        foreach ($request->headers->all() as $name => $values) {
            $headers[strtolower((string) $name)] = implode(', ', array_map(strval(...), $values));
        }
        $json = $request->isJson();
        $body = $json ? $request->json()->all() : $request->request->all();
        // A body of another type is kept as text: the app may parse it by itself. So is JSON that says it is a form.
        [$text, $overflow] = $json && $body !== [] ? ['', ''] : self::text($request);
        if ($body !== [] && $request->getContentTypeFormat() === 'form' && !str_starts_with((string) $request->headers->get('Content-Type'), 'multipart/')) {
            $body = [$body, Facts::pairs($text)];
        }
        if ($text !== '' && ($body === [] || str_contains('{[<', ltrim($text)[0] ?? ' '))) {
            $body = $body === [] ? $text : [$body, $text];
        }
        return new Facts(
            $request->getMethod(),
            $request->getPathInfo(),
            $request->query->all(),
            $body,
            $request->cookies->all(),
            $headers,
            $request->ip(),
            $request->isSecure(),
            self::files($request->files->all()),
            $request->getRequestUri(),
            $overflow,
        );
    }

    /**
     * The body as it came. Never the whole of a huge one: the app may be handing it on piece by piece.
     *
     * @return array{string, string} the text, and why it is not whole or ''
     */
    private static function text(Request $request): array
    {
        $body = $request->getContent(true);
        $text = (string) stream_get_contents($body, self::MOST_BODY + 1);
        if (stream_get_meta_data($body)['seekable']) {
            rewind($body);
        }
        return strlen($text) > self::MOST_BODY ? ['', 'too-much-text'] : [$text, ''];
    }

    /**
     * @param array<mixed> $files
     * @return array<mixed>
     */
    private static function files(array $files): array
    {
        return array_map(static fn (mixed $file): array => match (true) {
            is_array($file) => self::files($file),
            $file instanceof UploadedFile => [$file->getClientOriginalName(), $file->getClientOriginalPath(), $file->getClientMimeType()],
            default => [],
        }, $files);
    }
}
