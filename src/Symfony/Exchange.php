<?php

declare(strict_types=1);

namespace Wiqa\Symfony;

use Symfony\Component\HttpFoundation\BinaryFileResponse;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Wiqa\Answer;
use Wiqa\Facts;
use Wiqa\Reply\Reply;
use Wiqa\SentFile;
use Wiqa\Visit;

/** Requests and responses of HttpFoundation, which Symfony and Laravel share. */
final class Exchange
{
    public static function facts(Request $request): Facts
    {
        $headers = [];
        foreach ($request->headers->all() as $name => $values) {
            $headers[strtolower((string) $name)] = implode(', ', array_map(strval(...), $values));
        }
        $body = $request->request->all();
        return new Facts(
            ...Facts::rest($body, $headers['content-type'] ?? '', $request->getContent(true)),
            method: $request->getMethod(),
            path: $request->getPathInfo(),
            query: $request->query->all(),
            body: $body,
            cookies: array_filter($request->cookies->all(), is_string(...)),
            headers: $headers,
            peer: $request->getClientIp(),
            https: $request->isSecure(),
            files: iterator_to_array(self::files($request->files->all(), ''), false),
            target: $request->getRequestUri(),
            socket: $request->server->get('REMOTE_ADDR'),
        );
    }

    public static function reply(Response $response): Reply
    {
        $headers = [];
        foreach ($response->headers->all() as $name => $values) {
            $headers[strtolower((string) $name)] = array_map(strval(...), array_values((array) $values));
        }
        return new Reply(
            $response->getStatusCode(),
            $headers,
            static fn (): string => (string) $response->getContent(),
            $response instanceof BinaryFileResponse ? $response->getFile()->getPathname() : null,
        );
    }

    public static function response(Answer $answer): Response
    {
        return new Response($answer->body, $answer->status, $answer->headers);
    }

    /** The content of a stream is made while it is sent, after everything else is done. */
    public static function watchStream(Response $response, Visit $visit): void
    {
        $callback = $response instanceof StreamedResponse && method_exists($response, 'getCallback') ? $response->getCallback() : null;
        if ($callback !== null) {
            $response->setCallback(static fn (): mixed => $visit->within($callback));
        }
    }

    /**
     * @param array<mixed> $files
     * @return iterable<SentFile>
     */
    private static function files(array $files, string $field): iterable
    {
        foreach ($files as $name => $file) {
            $name = $field === '' ? (string) $name : "{$field}[$name]";
            if (is_array($file)) {
                yield from self::files($file, $name);
            } elseif ($file instanceof UploadedFile) {
                $folders = method_exists($file, 'getClientOriginalPath') ? $file->getClientOriginalPath() : '';
                yield new SentFile($name, $file->getClientOriginalName(), $file->getClientMimeType(), $file->getPathname(), null, $folders);
            }
        }
    }
}
