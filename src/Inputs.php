<?php

declare(strict_types=1);

namespace Wiqa;

use Wiqa\Engine\Sql;
use Wiqa\Engine\Text;

/**
 * Every text the user sent, in the forms an app is likely to use it. All of it is kept: a cap that dropped values or cut
 * them short would let an attacker pad the request and slip the real payload past the checks. Only absurd requests go
 * over the limits, and they are flagged as oversized-input instead of being half read.
 */
final class Inputs
{
    /** Fields that hold a password or a code. */
    public const SECRET_NAME = '/(^|[_\-.])(pass(word|phrase)?|passwd|pwd|otp|pin|passcode)$|[a-z]Pass(word|phrase)$/iD';
    private const MOST_BYTES = 16_000_000;
    /** Memory the texts may take, each with about so much besides its own bytes. */
    private const MOST_KEPT = 36_000_000;
    private const TEXT_BYTES = 100;
    private const MOST_DEPTH = 256;
    /** How many times over a text is read as encoded. */
    private const MOST_DECODING = 2;
    /** Memory that JSON inside a text may take once it is parsed: about so much per list or object, and per value. */
    private const MOST_JSON_BYTES = 32_000_000;
    private const JSON_NODE_BYTES = 400;
    private const JSON_VALUE_BYTES = 40;
    /** The forms of a text from this length on are not kept but made again when a statement is long enough to hold one. */
    private const LONG = 65_536;
    /** Texts from which on they are told apart by a hash nobody outside can work out: see keep(). */
    private const MANY = 1_000;
    private const MOST_TICKED = 100_000;
    private const EDGE = " \n\r\t\v\f\0";
    /** What trim() and Laravel's TrimStrings take off, together: what is left is a part of the value however it was trimmed. */
    private const BLANK = '[\s\x{0}\x{85}\x{A0}\x{AD}\x{34F}\x{61C}\x{115F}\x{1160}\x{1680}\x{17B4}\x{17B5}\x{180E}\x{2000}-\x{200F}\x{2028}\x{2029}'
        . '\x{202F}\x{205F}-\x{2065}\x{206A}-\x{206F}\x{2800}\x{3000}\x{3164}\x{FEFF}\x{FFA0}\x{1D159}\x{1D173}-\x{1D17A}\x{E0020}]';
    /** Decoded bytes that hold one of these are no text. */
    private const CONTROLS = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0E\x0F\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F";
    private const BASE64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-';
    private const SHORTEST_BASE64 = 8;
    /** Texts with the look of an attack that are spelled in every way. After them each is spelled in the last way only. */
    private const MOST_SPELLED = 1000;
    private const SHORTEST_PIECE = 3;
    private const NO_OPERATOR = '(?!.*\b(?:or|and|xor|not|is|in|i?like|rlike|regexp|glob|match|between|div|mod|collate)\b)';
    /**
     * Words people write that raw SQL of an app may hold too, and that do nothing by themselves: a name in quotes or brackets,
     * one with a quote on one side (my dogs' toys, the 'new arrivals'), count(*), and the 1=1 that WordPress starts its
     * conditions with. Beside quotes no operator may stand: 'or 1 or' closes the app's own quotes and opens them again.
     */
    private const EVERYDAY_PIECE = '/^(?:\(?([\'"`])' . self::NO_OPERATOR . '[\w .:@\x80-\xFF]+\1\)?'
        . '|[\'"`]?' . self::NO_OPERATOR . '[\w\x80-\xFF]+[\'"`]?|(?:count|max|min|sum|avg|now|lower|upper|date|coalesce)\((?:\w*|\*)\)|(?:where )?1=1)$/Dis';
    /** Path parameters start this early at the latest. */
    private const MOST_SEGMENTS = 32;

    /** @var list<string> */
    private array $texts = [];
    /** @var list<string> words and numbers alone: no attack on a statement, but a host or a name in a template */
    private array $plain = [];
    /**
     * What only a shell gives a meaning: words in backticks, a name in SQL, and texts with a new line at one end, which every
     * other place is judged without.
     *
     * @var array<string, true>
     */
    private array $ticked = [];
    /** @var list<string> as sent, LONG bytes or more */
    private array $long = [];
    /** @var array<int|string, true> */
    private array $known = [];
    /** @var array<int|string, int> the texts taken apart, and how far inside another text they were */
    private array $read = [];
    private int $bytes = 0;
    private int $spelled = 0;
    private int $kept = 0;
    private string $overflow = '';

    private function __construct(private readonly int $seed)
    {
    }

    public static function of(Facts $facts): self
    {
        $inputs = new self(random_int(0, PHP_INT_MAX));
        $inputs->add($facts);
        return $inputs;
    }

    /** More that turned out to be the user's: the parameters of the route that was found, or a request inside this one. */
    public function add(mixed $sent): void
    {
        if (!$sent instanceof Facts) {
            $this->walk($sent, 0);
            return;
        }
        $this->walk($sent->query, 0);
        $this->walk($sent->body, 0);
        $this->walk($sent->pairs, 0);
        $this->text($sent->text, 0);
        $this->path($sent->path);
        $this->text($sent->target, 0);
        $this->walk(Facts::pairs(explode('?', $sent->target, 2)[1] ?? ''), 0);
        $this->walk($sent->cookies, 0);
        foreach ($sent->files as $file) {
            $this->walk([$file->field, $file->name, $file->folders, $file->type], 0);
        }
        foreach ($sent->headers as $name => $value) {
            if ($name !== 'cookie') {
                $this->text($value, 0); // apps log the browser, the address before the proxy... and build queries from them
            }
            if ($name === 'authorization' && strncasecmp($value, 'basic ', 6) === 0) {
                $this->walk(explode(':', (string) base64_decode(substr($value, 6)), 2), 0);
            }
        }
        $this->overflow = $this->overflow === '' ? $sent->overflow : $this->overflow;
    }

    /** @return list<string> all but the long ones */
    public function strings(): array
    {
        return $this->texts;
    }

    /** @return list<string> strings(), and the words that only a shell gives a meaning */
    public function forShell(): array
    {
        return $this->ticked === [] ? $this->texts : [...$this->texts, ...array_map(strval(...), array_keys($this->ticked))];
    }

    /** @return list<string> the words and numbers that strings() leaves out */
    public function plain(): array
    {
        return $this->plain;
    }

    /**
     * The texts too long to be kept in every form: they are made one after the other.
     *
     * @param int $most the length of what they are looked for in: longer ones are not in it
     * @return iterable<string>
     */
    public function long(int $most): iterable
    {
        if ($most < self::LONG) {
            return;
        }
        $seen = [];
        foreach ($this->long as $text) {
            foreach ($this->forms($this->readings($text)) as $form) {
                $length = strlen($form);
                if ($length < self::LONG || $length > $most) {
                    continue;
                }
                $mark = hash('xxh128', $form, true, ['seed' => $this->seed]);
                if (!isset($seen[$mark])) {
                    $seen[$mark] = true;
                    yield $form;
                }
            }
        }
    }

    /** Why the request could not be read whole, or ''. */
    public function overflow(): string
    {
        return $this->overflow;
    }

    private function path(string $path): void
    {
        $this->text(rawurldecode($path), 0);
        $segments = explode('/', trim($path, '/'));
        foreach ($segments as $segment) {
            $this->text(rawurldecode($segment), 0);
        }
        // a parameter may take in the rest of the path, slashes and all: /page/{slug} with slug = .*
        for ($i = 1; $i < min(count($segments) - 1, self::MOST_SEGMENTS); $i++) {
            $this->text(rawurldecode(implode('/', array_slice($segments, $i))), 0);
        }
    }

    private function walk(mixed $node, int $depth, int $decoded = 0): void
    {
        if ($this->overflow !== '') {
            return;
        }
        if ($depth > self::MOST_DEPTH) {
            $this->overflow = 'too-deep';
        } elseif (is_string($node)) {
            $this->text($node, $decoded);
        } elseif (is_int($node) || is_float($node)) {
            if ($node < 0 || is_float($node)) {
                $this->keep((string) $node); // 5 is one number wherever it stands, and never an attack
            } else {
                $this->plain[] = (string) $node;
            }
        } elseif (is_array($node) || $node instanceof \stdClass) {
            foreach ((array) $node as $key => $value) {
                if (is_string($key)) {
                    $this->text($key, $decoded);
                }
                $this->walk($value, $depth + 1, $decoded);
            }
        }
    }

    /** A text, and what the usual functions make of it: apps tidy and decode a value before they use it. */
    private function text(string $sent, int $decoded): void
    {
        $text = self::trimmed($sent);
        if ($text === '' || $this->overflow !== '') {
            return;
        }
        $this->edged($sent, $text);
        if (self::isPlain($text)) {
            $this->plain[] = $text;
            foreach (self::decoded($text) as $form) {
                $this->text($form, $decoded + 1); // base64 looks like a word
            }
            return;
        }
        // read, not only kept: a word of another text was never decoded. JSON inside is followed so far, so the depth counts.
        $mark = $this->mark($text);
        if (($this->read[$mark] ?? PHP_INT_MAX) <= $decoded) {
            return;
        }
        $this->read[$mark] = $decoded;
        $this->bytes += strlen($text);
        if ($this->bytes > self::MOST_BYTES) {
            $this->overflow = 'too-much-text';
            return;
        }
        $readings = $this->readings($text);
        if (strlen($text) >= self::LONG) {
            $this->long[] = $text;
            $forms = $this->shorter($readings);
        } else {
            $forms = $this->forms($readings);
        }
        foreach ($forms as $json => $form) {
            if (strlen($form) < self::LONG) {
                $this->keep($form);
            }
            if ($json && $decoded < self::MOST_DECODING && ($form[0] === '{' || $form[0] === '[')) {
                $this->json($form, $decoded + 1);
            }
            if ($this->overflow !== '') {
                return;
            }
        }
        foreach ($readings as $reading) {
            $this->pieces($reading);
        }
    }

    /** JSON sent inside a value: ?filter={"name":...}, or a body that says it is plain text. */
    private function json(string $text, int $decoded): void
    {
        $nodes = substr_count($text, '{') + substr_count($text, '[');
        $size = $nodes * self::JSON_NODE_BYTES + substr_count($text, ',') * self::JSON_VALUE_BYTES;
        if ($size > self::MOST_JSON_BYTES) {
            // PHP 8.2 cannot tell JSON from other text without the memory it takes
            $this->overflow = !function_exists('json_validate') || json_validate($text, self::MOST_DEPTH) ? 'too-much-json' : $this->overflow;
            return;
        }
        $parsed = json_decode($text, true, self::MOST_DEPTH, JSON_BIGINT_AS_STRING);
        if (json_last_error() === JSON_ERROR_DEPTH) {
            $this->overflow = 'too-deep';
        } else {
            $this->walk($parsed, 0, $decoded);
        }
    }

    /**
     * A text in all its readings, and what tidying makes of each.
     *
     * @param list<string> $readings
     * @return iterable<string> none empty
     */
    private function forms(array $readings): iterable
    {
        foreach ($readings as $reading) {
            yield true => $reading;
            foreach (self::tidied($reading) as $json => $form) {
                $form = self::trimmed($form);
                if ($form !== '' && $form !== $reading) {
                    yield $json => $form;
                }
            }
            foreach (Rewritten::spaced($reading) as $form) {
                yield false => $form;
            }
            foreach (Rewritten::kept($reading, $spelled = Rewritten::isSpelled($reading), $this->spelled + (int) $spelled <= self::MOST_SPELLED) as $form) {
                yield false => $form;
            }
            $this->spelled += (int) $spelled;
        }
    }

    /** A new line that trimmed() took off ends a command and starts the next: kept with the blanks at that end alone. */
    private function edged(string $sent, string $text): void
    {
        if ($text === '' || strlen($sent) === strlen($text) || strpbrk($sent, "\n\r") === false) {
            return;
        }
        $first = rtrim($sent, self::EDGE);
        $last = ltrim($sent, self::EDGE);
        if (strcspn($first, "\n\r") < strspn($first, self::EDGE)) {
            $this->shellOnly($first);
        }
        if (strpbrk(substr($last, strlen(rtrim($last, self::EDGE))), "\n\r") !== false) {
            $this->shellOnly($last);
        }
    }

    private function shellOnly(string $text): void
    {
        if (isset($this->ticked[$text])) {
            return;
        }
        $this->ticked[$text] = true;
        $this->kept += self::TEXT_BYTES + strlen($text);
        if (count($this->ticked) > self::MOST_TICKED || $this->kept > self::MOST_KEPT) {
            $this->overflow = 'too-many-values';
        }
    }

    /** @return list<string> the text, and all it may have been encoded from */
    private function readings(string $text): array
    {
        $readings = [$text];
        for ($i = 0, $level = 0; $level < self::MOST_DECODING; $level++) {
            for ($end = count($readings); $i < $end; $i++) {
                foreach (self::decoded($readings[$i]) as $whole) {
                    $form = self::trimmed($whole);
                    $this->edged($whole, $form);
                    if ($form !== '' && !in_array($form, $readings, true)) {
                        $readings[] = $form;
                    }
                }
            }
        }
        return $readings;
    }

    /** @return iterable<string> */
    private static function decoded(string $text): iterable
    {
        if (strpbrk($text, '%+') !== false) {
            yield urldecode($text);
        }
        if (str_contains($text, '&')) {
            yield html_entity_decode($text, ENT_QUOTES | ENT_HTML5);
        }
        if (strlen($text) >= self::SHORTEST_BASE64 && strspn($text, self::BASE64) >= strlen(rtrim($text, '='))) {
            $bytes = (string) base64_decode(strtr($text, '-_', '+/'));
            if (strcspn($bytes, self::CONTROLS) === strlen($bytes) && preg_match('//u', $bytes) === 1) {
                yield $bytes; // a pagination cursor, a token
            }
        }
    }

    /** @return iterable<string> */
    private static function tidied(string $text): iterable
    {
        $backslash = str_contains($text, '\\');
        if ($backslash) {
            yield true => stripslashes($text);
        }
        if (str_contains($text, '<')) {
            yield true => strip_tags($text);
        }
        if (strpbrk($text, '%_') !== false) {
            yield false => addcslashes($text, '%_'); // for LIKE
            if ($backslash) {
                yield false => addcslashes($text, '%_\\');
            }
        }
        // escaped for another server: \' ends a string on PostgreSQL and SQLite, and \'' on MySQL
        if (strpbrk($text, '\'"') !== false) {
            yield false => addslashes($text);
            if ($backslash) {
                yield false => str_replace("'", "''", $text);
            }
            if ($backslash || str_contains($text, '"')) {
                yield false => str_replace("'", "\\'", $text); // that one sign alone
            }
        }
        // letters beyond ASCII change their bytes with their case. ASCII ones are compared without it.
        if (function_exists('mb_strtolower') && preg_match('/[\x80-\xFF]/', $text) !== 0) {
            yield false => mb_strtolower($text, 'UTF-8');
            yield false => mb_strtoupper($text, 'UTF-8');
        }
    }

    /**
     * @param list<string> $readings
     * @return iterable<string> of the forms of a long text those that may be short, or JSON: long() makes the others
     */
    private function shorter(array $readings): iterable
    {
        foreach ($readings as $reading) {
            yield true => $reading;
            if (str_contains($reading, '<') && ($form = self::trimmed(strip_tags($reading))) !== '') {
                yield true => $form;
            }
            if (str_contains('{[', $reading[0]) && ($form = stripslashes($reading)) !== $reading) {
                yield true => $form;
            }
            foreach (Rewritten::spaced($reading) as $form) {
                yield false => $form;
            }
            foreach (Rewritten::kept($reading, $spelled = Rewritten::isSpelled($reading), $this->spelled + (int) $spelled <= self::MOST_SPELLED) as $form) {
                yield false => $form;
            }
            $this->spelled += (int) $spelled;
        }
    }

    /** The words and the items of a text, for an app that makes a condition out of each. */
    private function pieces(string $text): void
    {
        // a file sent as the body itself is full of chance "words": they are looked at only as far as there is room, since an
        // upload is not to be refused for them
        $room = strlen($text) >= self::LONG && str_contains($text, "\0") ? self::MOST_KEPT >> 1 : PHP_INT_MAX;
        foreach ([" \t\r\n", ',', ';', '|', "\r\n", '&'] as $between) {
            if (strpbrk($text, $between) === false) {
                continue;
            }
            for ($at = 0, $n = strlen($text); $at < $n; $at += $length + 1) {
                $length = strcspn($text, $between, $at);
                $piece = $length < self::SHORTEST_PIECE ? '' : trim(substr($text, $at, $length), " \t\r\n");
                if (strlen($piece) >= self::SHORTEST_PIECE && strlen($piece) < self::LONG && ($between === "\r\n" || $between === '&' ? Rewritten::injects($piece) || Rewritten::runs($piece) : self::tells($piece))) {
                    $this->keep($piece);
                } elseif (str_contains($piece, '`')) {
                    $this->ticked[$piece] = true;
                    $this->overflow = count($this->ticked) > self::MOST_TICKED ? 'too-many-values' : $this->overflow;
                }
                if ($this->overflow !== '' || $this->kept > $room) {
                    return;
                }
            }
        }
    }

    /**
     * Could a part of a text be an attack by itself? An item of several words with a keyword or a sign can. One word can when
     * it opens or closes a string or a comment, compares, calls a function or joins with a keyword: "name)" and "2024-01-01"
     * are in many texts, and a statement of the app's own may hold them by chance.
     */
    private static function tells(string $piece): bool
    {
        $quoted = strpbrk($piece, '\'"`') !== false || str_contains($piece, '$$'); // $$ opens a string on PostgreSQL
        if (!$quoted && strpbrk($piece, " \t\r\n") !== false) {
            return Sql::meaningful($piece);
        }
        $sign = $quoted || strpbrk($piece, '=<>;#') !== false || str_contains($piece, '--') || str_contains($piece, '/*') || str_contains($piece, '||')
            || Rewritten::runs($piece) || (strpbrk($piece, '(&+-*/') !== false && (preg_match('/\w\(/', $piece) === 1 || Sql::hasKeyword($piece)));
        return $sign && ($quoted || str_contains($piece, '/*') || preg_match('/[\w\x80-\xFF]/', $piece) === 1)
            && preg_match(self::EVERYDAY_PIECE, trim($piece, ',.?!:')) !== 1;
    }

    private static function isPlain(string $text): bool
    {
        return strspn($text, Text::WORD . ' ') === strlen($text) && !Sql::meaningful($text);
    }

    private function keep(string $text): void
    {
        // words and numbers alone, which most of a request is, take no room
        $mark = $this->mark($text);
        if (isset($this->known[$mark])) {
            return;
        }
        $this->kept += self::TEXT_BYTES + strlen($text);
        if ($this->kept > self::MOST_KEPT) {
            $this->overflow = 'too-many-values';
            return;
        }
        $this->known[$mark] = true;
        $this->texts[] = $text;
    }

    /** Thousands of texts made to share one place in a PHP table would make it slow. */
    private function mark(string $text): string|int
    {
        return count($this->texts) + count($this->read) < self::MANY && strlen($text) < self::LONG ? $text
            : unpack('q', hash('xxh3', $text, true, ['seed' => $this->seed]))[1];
    }

    /** Is this sign, by its first two bytes, none of the BLANK beyond ASCII? Known for ASCII and nearly all of Arabic. */
    private static function isSolid(string $lead, string $next): bool
    {
        return ($lead !== '' && $lead < "\x80") || $lead === "\xD9" || ($lead === "\xD8" && $next !== "\x9C");
    }

    private static function trimmed(string $text): string
    {
        $plain = trim($text, self::EDGE);
        if ($plain === '' || (self::isSolid($plain[0], $plain[1] ?? '') && ($plain[-1] < "\x80" || self::isSolid($plain[-2] ?? '', $plain[-1])))) {
            return $plain;
        }
        // the last part begins only at the first blank of a run, which keeps it linear
        $blank = self::BLANK;
        return preg_replace("~^$blank++|$blank(?<!$blank$blank)$blank*+$~u", '', $plain) ?? $plain;
    }
}
