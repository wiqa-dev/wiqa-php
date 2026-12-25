<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/**
 * Does markup carry script: an element that runs or embeds code, an on...= handler, a javascript: link target, SVG animation
 * that sets one of those, or an XML entity that hides markup? Plain drawings and documents pass. The same rules as
 * src/markup.rs of the Rust engine, which reads letter by letter; here each kind of thing is looked for over the whole text.
 */
final class Markup
{
    private const ACTIVE = 'script|iframe|object|embed|foreignobject';
    private const LINKS = ['href' => 1, 'src' => 1, 'action' => 1, 'formaction' => 1, 'to' => 1, 'from' => 1, 'by' => 1];
    /** Words that start with "on" and are no event handler ("one = 1" in an attribute position). */
    private const NOT_HANDLERS = ['one' => 1, 'ones' => 1, 'once' => 1, 'only' => 1, 'onto' => 1, 'ongoing' => 1, 'onward' => 1];
    private const TARGET = 'javascript:';
    private const BLANKS = "\t\n\v\f\r \xA0";
    private const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
    private const ENTITY_KEPT = 16;

    /** Where a tag stands inside a quoted value, or null: from there on quotes are not trusted. */
    private ?int $loose = null;

    private function __construct(private readonly string $text)
    {
    }

    /** @param string $text one byte per character: what is not ASCII is a letter like any other */
    public static function runs(string $text): bool
    {
        $markup = new self($text);
        return $markup->element() || $markup->entity() || $markup->tags() || ($markup->loose !== null && $markup->looseAttributes($markup->loose));
    }

    /** "<script", "<x:script": wherever it stands, even in a comment or a value. */
    private function element(): bool
    {
        $found = preg_match('/<(?:[!\w.\x80-\xFF-][\w.\x80-\xFF-]*:)*(?:' . self::ACTIVE . ')(?![\w.\x80-\xFF])/i', $this->text);
        return $found !== 0; // false: more than can be looked at
    }

    /** An entity whose text holds an escaped "<", or that is loaded from elsewhere. */
    private function entity(): bool
    {
        if (stripos($this->text, '!entity') === false) {
            return false;
        }
        $count = preg_match_all('/<(?:[!\w.\x80-\xFF-][\w.\x80-\xFF-]*:)*!entity(?=[\t-\r ])/i', $this->text, $found, PREG_OFFSET_CAPTURE);
        if ($count === false) {
            return true;
        }
        foreach ($found[0] as $n => [$opening, $at]) {
            $from = $at + strlen($opening);
            $to = $found[0][$n + 1] ?? [];
            if ($this->declares(substr($this->text, $from, ($to === [] ? strlen($this->text) : $to[1] + strlen($to[0])) - $from))) {
                return true;
            }
        }
        return false;
    }

    private function declares(string $text): bool
    {
        for ($at = 0, $n = strlen($text); $at < $n;) {
            $length = strcspn($text, "\"'>", $at);
            if (preg_match('/%|(?<![a-z])(?:system|public)[\t-\r \xA0]/i', substr($text, $at, $length)) !== 0) {
                return true;
            }
            $at += $length + 1;
            $quote = $text[$at - 1] ?? '>';
            if ($quote === '>') {
                return false;
            }
            $end = strpos($text, $quote, $at);
            $value = substr($text, $at, ($end === false ? $n : $end) - $at);
            if (preg_match('/&#0*\+?0*(?:60|38);|&#x0*\+?0*(?:3c|26);/i', $value) !== 0) {
                return true;
            }
            $at = $end === false ? $n : $end + 1;
        }
        return false;
    }

    /** The tokenizer of the HTML standard, which reads well-formed XML the same way. */
    private function tags(): bool
    {
        $text = $this->text;
        $n = strlen($text);
        for ($at = strpos($text, '<'); $at !== false; $at = strpos($text, '<', $at)) {
            $at++;
            if ($at >= $n) {
                return false;
            }
            if (!self::startsName($text[$at])) {
                $at += $text[$at] === '<' ? 0 : 1;
            } else {
                $at += strcspn($text, self::BLANKS . '/>', $at);
                if ($this->attributes($at)) {
                    return true;
                }
            }
            if ($at >= $n) {
                return false;
            }
        }
        return false;
    }

    /** The attributes of the tag whose name ends at $at, which is moved behind the tag. */
    private function attributes(int &$at): bool
    {
        $text = $this->text;
        $n = strlen($text);
        while (true) {
            $at += strspn($text, self::BLANKS . '/', $at);
            if ($at >= $n || $text[$at] === '>') {
                $at++;
                return false;
            }
            $length = 1 + strcspn($text, self::BLANKS . '=/>', $at + 1);
            $name = substr($text, $at, $length);
            $at += $length;
            $at += strspn($text, self::BLANKS, $at);
            if (($text[$at] ?? '') !== '=') {
                continue;
            }
            if (self::isHandler($name)) {
                return true;
            }
            $at++;
            $at += strspn($text, self::BLANKS, $at);
            $quote = $text[$at] ?? '>';
            if ($quote === '>') {
                continue;
            }
            $quoted = $quote === '"' || $quote === "'";
            $length = $quoted ? strcspn($text, $quote, ++$at) : strcspn($text, self::BLANKS . '>', $at);
            $value = substr($text, $at, $length);
            if ($quoted && $this->loose === null && preg_match('/<[a-z_:\x80-\xFF]/i', $value, $tag, PREG_OFFSET_CAPTURE) === 1) {
                $this->loose = $at + $tag[0][1] + 1;
            }
            $at += $length + ($quoted ? 1 : 0);
            $goal = self::goal($name);
            if ($goal !== '' && self::opensScript($goal, $value)) {
                return true;
            }
        }
    }

    /**
     * "<" and a name inside a quoted value: either odd text, or a quote opened in a comment that hides a real tag from this
     * reader. From there on any handler or link target counts.
     */
    private function looseAttributes(int $from): bool
    {
        $text = substr($this->text, $from);
        $count = preg_match_all('~(?<=[\t-\r \xA0"\'/><])([^\t-\r \xA0"\'/><=]++)[\t-\r \xA0]*+=~', $text, $found, PREG_OFFSET_CAPTURE);
        if ($count === false) {
            return true;
        }
        $open = null; // a link target whose value starts here, up to the next one at the latest
        foreach ($found[1] as $n => [$name, $at]) {
            if (self::isHandler($name)) {
                return true;
            }
            $goal = self::goal($name);
            if ($goal !== '') {
                if ($open !== null && self::looseValue($text, $open[0], $open[1], $at)) {
                    return true;
                }
                $open = [$goal, $at + strlen($found[0][$n][0])];
            }
        }
        return $open !== null && self::looseValue($text, $open[0], $open[1], strlen($text));
    }

    private static function looseValue(string $text, string $goal, int $at, int $end): bool
    {
        $at += strspn($text, self::BLANKS, $at);
        $at += strspn($text, "\"'", $at, 1);
        return $at < $end && self::opensScript($goal, substr($text, $at, min($end - $at, strcspn($text, "\"'>", $at))));
    }

    private static function isHandler(string $name): bool
    {
        return strlen($name) > 2 && strncasecmp($name, 'on', 2) === 0 && strspn($name, self::LETTERS) === strlen($name)
            && !isset(self::NOT_HANDLERS[strtolower($name)]);
    }

    /** What the attribute's value is looked at for: '' for nothing. */
    private static function goal(string $name): string
    {
        $colon = strrpos($name, ':'); // a namespace prefix can be any word
        $name = strtolower($colon === false ? $name : substr($name, $colon + 1));
        return match (true) {
            $name === 'attributename' => 'handler',
            $name === 'values' => 'links',
            isset(self::LINKS[$name]) => 'link',
            default => '',
        };
    }

    /** Is this value a link to javascript:, or for the attributeName of an animation the name of a handler? */
    private static function opensScript(string $goal, string $value): bool
    {
        $matched = '';
        for ($at = 0, $n = strlen($value); $at < $n;) {
            $c = $value[$at++];
            if ($c === '&') {
                [$c, $at] = self::reference($value, $at);
                if ($c === null) {
                    return true; // the file's own entity where the link begins: its text is not visible here
                }
            }
            if ($c === '' || $c <= ' ' || $c === "\xA0") {
                continue; // browsers drop these around and inside the scheme
            }
            if ($c === ';' && $goal === 'links') {
                $matched = '';
                continue;
            }
            $matched .= strtolower($c);
            $fits = $goal === 'handler' ? preg_match('/^(?:o|on|on[a-z])$/D', $matched) === 1 : str_starts_with(self::TARGET, $matched);
            if ($fits && strlen($matched) === ($goal === 'handler' ? 3 : strlen(self::TARGET))) {
                return true;
            }
            if (!$fits) {
                if ($goal !== 'links') {
                    return false;
                }
                $at = self::nextLink($value, $at);
                $matched = '';
            }
        }
        return false;
    }

    /** Behind the next ";" that is not the end of a character reference. */
    private static function nextLink(string $value, int $at): int
    {
        for ($n = strlen($value); $at < $n;) {
            $at += strcspn($value, ';&', $at) + 1;
            if (($value[$at - 1] ?? ';') === ';') {
                return $at;
            }
            [$c, $at] = self::reference($value, $at);
            if ($c === ';') {
                return $at;
            }
        }
        return $at;
    }

    /**
     * The character reference behind a "&".
     *
     * @return array{?string, int} the character ('' for one that is dropped, null for a name only the file knows), and where to go on
     */
    private static function reference(string $value, int $at): array
    {
        if (preg_match('/\G(?:#(?:x([0-9a-f]*)|([0-9]*))|[a-z_:\x80-\xFF][\w:.\x80-\xFF-]*+)?/i', $value, $found, 0, $at) !== 1) {
            return [null, $at];
        }
        $name = strtolower($found[0]);
        $end = $at + strlen($name);
        $closed = ($value[$end] ?? '') === ';';
        if ($end === strlen($value)) {
            return ['', $end]; // cut short: nothing is known
        }
        if ($name !== '' && $name[0] === '#') {
            $digits = ltrim(($found[1] ?? '') . ($found[2] ?? ''), '0');
            $hex = ($name[1] ?? '') === 'x';
            $code = strlen($digits) > self::ENTITY_KEPT - 6 ? 0xFFFD : (int) ($hex ? hexdec($digits) : $digits);
            $some = $hex ? strlen($name) > 2 : strlen($name) > 1; // "&#;" is no character
            return [$some && $code < 0x80 ? chr($code) : "\xFF", $end + ($closed ? 1 : 0)];
        }
        if (!$closed) {
            return ['&', $at]; // "&next=" is a plain ampersand
        }
        return [match ($name) {
            'colon' => ':', 'tab', 'newline' => '', 'amp', 'lt', 'gt', 'quot', 'apos', '' => '&', default => null,
        }, $end + 1];
    }

    private static function startsName(string $c): bool
    {
        return $c >= "\x80" || $c === '_' || $c === ':' || str_contains(self::LETTERS, $c);
    }
}
