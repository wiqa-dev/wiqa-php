<?php

declare(strict_types=1);

namespace Wiqa\Psr;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Message\UploadedFileInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Wiqa\Answer;
use Wiqa\Blocked;
use Wiqa\Facts;
use Wiqa\Reply\Reply;
use Wiqa\SentFile;
use Wiqa\Visit;
use Wiqa\Wiqa;

/** PSR-15 middleware, for Slim, Mezzio and others. It has to be the outermost one: in Slim that is the one added last. */
final class Protect implements MiddlewareInterface
{
    private const PIECE = 1_048_576;

    private readonly ?StreamFactoryInterface $streams;

    /** @param StreamFactoryInterface|null $streams for servers whose request bodies can be read only once */
    public function __construct(private readonly Wiqa $wiqa, private readonly ResponseFactoryInterface $responses, ?StreamFactoryInterface $streams = null)
    {
        $this->streams = $streams ?? ($responses instanceof StreamFactoryInterface ? $responses : null);
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        $request = $this->wiqa->harmless('body', fn (): ServerRequestInterface => $this->readable($request)) ?? $request;
        $visit = $this->wiqa->begin(static fn (): Facts => self::facts($request));
        if ($visit === null) {
            return $handler->handle($request);
        }
        try {
            if ($visit->answer !== null) {
                return $this->response($visit->answer);
            }
            $response = $handler->handle($request);
            $answer = $this->wiqa->finish($visit, self::reply($response));
        } catch (Blocked $refusal) {
            $answer = $this->wiqa->refusal($refusal->finding, $visit);
        } finally {
            $visit->leave();
        }
        if ($answer !== null) {
            $response = $this->response($answer);
        }
        // in a worker that lives on, what it does next is no part of this request, unless the body is still to be made
        if (PHP_SAPI === 'cli' && $response->getBody()->isSeekable() && Visit::running() === null) {
            Visit::end();
        }
        return $response;
    }

    /** With a body that can be read here and by the app after it. */
    private function readable(ServerRequestInterface $request): ServerRequestInterface
    {
        $body = $request->getBody();
        if ($body->isSeekable() || $this->streams === null) {
            return $request;
        }
        $copy = fopen('php://temp', 'w+b');
        while (!$body->eof() && ($piece = $body->read(self::PIECE)) !== '') {
            fwrite($copy, $piece);
        }
        rewind($copy);
        return $request->withBody($this->streams->createStreamFromResource($copy));
    }

    private static function facts(ServerRequestInterface $request): Facts
    {
        $headers = array_change_key_case(array_map(static fn (array $values): string => implode(', ', $values), $request->getHeaders()));
        $server = $request->getServerParams();
        // as it was sent: many a library tidies it up
        $target = (string) ($server['REQUEST_URI'] ?? $request->getRequestTarget());
        $path = $request->getUri()->getPath();
        return new Facts(
            ...self::rest($request, $headers['content-type'] ?? ''),
            method: $request->getMethod(),
            // "//x" is not "/x", though a library may make one slash of two
            path: str_starts_with($target, '//') ? explode('?', $target, 2)[0] : ($path === '' ? '/' : $path),
            query: $request->getQueryParams(),
            body: is_object($request->getParsedBody()) ? json_decode((string) json_encode($request->getParsedBody()), true) : $request->getParsedBody(),
            cookies: Facts::cookies($request->getCookieParams()),
            headers: $headers,
            peer: $server['REMOTE_ADDR'] ?? null,
            https: $request->getUri()->getScheme() === 'https',
            files: iterator_to_array(self::files($request->getUploadedFiles(), ''), false),
            target: $target,
            socket: $server['REMOTE_ADDR'] ?? null,
        );
    }

    /** @return array{text?: string, pairs?: list<string>, overflow?: string, unread?: string, form?: array<mixed>} */
    private static function rest(ServerRequestInterface $request, string $type): array
    {
        $body = $request->getBody();
        if (!$body->isSeekable()) {
            return $body->eof() ? [] : ['unread' => 'body-not-inspected'];
        }
        $body->rewind();
        $rest = Facts::restOf($request->getParsedBody(), $type, static function (int $most) use ($body): string {
            for ($text = ''; strlen($text) < $most && !$body->eof(); $text .= $piece) {
                $piece = $body->read(min($most - strlen($text), self::PIECE));
                if ($piece === '') {
                    break;
                }
            }
            return $text;
        });
        $body->rewind();
        return $rest;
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
            } elseif ($file instanceof UploadedFileInterface) {
                yield new SentFile($name, (string) $file->getClientFilename(), (string) $file->getClientMediaType(), null, static fn (): mixed => self::content($file));
            }
        }
    }

    /** @return resource|null a copy: the app moves the file itself, and a stream that was detached is gone */
    private static function content(UploadedFileInterface $file): mixed
    {
        if ($file->getError() !== UPLOAD_ERR_OK) {
            return null;
        }
        $stream = $file->getStream();
        $path = $stream->getMetadata('uri');
        if (is_string($path) && is_file($path)) {
            return @fopen($path, 'rb') ?: null;
        }
        $copy = fopen('php://temp', 'w+b');
        $stream->rewind();
        while (!$stream->eof() && ($piece = $stream->read(self::PIECE)) !== '') {
            fwrite($copy, $piece);
        }
        $stream->rewind();
        rewind($copy);
        return $copy;
    }

    private static function reply(ResponseInterface $response): Reply
    {
        $body = $response->getBody();
        $file = $body->getMetadata('uri');
        return new Reply(
            $response->getStatusCode(),
            array_change_key_case(array_map(array_values(...), $response->getHeaders())),
            $body->isSeekable() ? static fn (): string => (string) $body : null,
            is_string($file) && is_file($file) && ($body->getMetadata('mode') === 'r' || $body->getMetadata('mode') === 'rb') ? $file : null,
        );
    }

    private function response(Answer $answer): ResponseInterface
    {
        $response = $this->responses->createResponse($answer->status);
        foreach ($answer->headers as $name => $value) {
            $response = $response->withHeader($name, $value);
        }
        $response->getBody()->write($answer->body);
        return $response;
    }
}
