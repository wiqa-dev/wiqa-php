<?php

declare(strict_types=1);

namespace Wiqa\Door;

use Wiqa\Engine\Detect;
use Wiqa\Engine\Upload;
use Wiqa\Facts;
use Wiqa\Finding;
use Wiqa\SentFile;

/**
 * What is judged before the app sees the request: orders of MongoDB ("$ne") where a value belongs, patterns that stall a search,
 * markup that runs script, PHP objects and XML that make the server act when they are read, and uploaded files.
 * SQL, commands, files and addresses are judged later, at the call, where there is no guessing.
 */
final class Scan
{
    private const MOST_DEPTH = 256;
    private const MOST_VALUES = 500_000;
    private const MOST_FILES_REPORTED = 20;
    private const PIECE = 1_048_576;
    private const LONGEST_DECLARATIONS = 4_194_304;
    /** It names the encoding. */
    private const FIRST_LINE = '/^\s*+<\?xml[^>]{0,240}/';
    private const MARK_OF_ORDER = "\xEF\xBB\xBF\xFE\xFF";
    /** <!DOCTYPE a SYSTEM "x" [ declarations ]> with what stands in quotes, comments and instructions taken whole. */
    private const DOCUMENT_TYPE = '~^<!DOCTYPE(?:[^\[>"\']++|"[^"]*+"|\'[^\']*+\')*+(?:>|\[(?:<!--(?:[^-]++|-(?!->))*+-->|<\?(?:[^?]++|\?(?!>))*+\?>|[^\]"\'<]++|"[^"]*+"|\'[^\']*+\'|<(?!!--|\?))*+\]\s*+>)~s';
    /** These start with "$" but do nothing in a filter: JSON Schema, and typed values as MongoDB writes them. */
    private const SCHEMA = ['$schema', '$ref', '$id', '$anchor', '$defs', '$comment', '$vocabulary', '$dynamicRef', '$dynamicAnchor',
        '$oid', '$date', '$numberLong', '$numberInt', '$numberDouble', '$numberDecimal', '$binary', '$uuid', '$timestamp', '$minKey', '$maxKey', '$symbol'];
    /** OData (?$top=10): a name in the address whose value is a text. */
    private const ODATA = ['$filter', '$select', '$top', '$skip', '$orderby', '$count', '$expand', '$format', '$search'];
    private const BRACKET = '/\[\s*(\$[A-Za-z]+)\s*\]/';
    /** serialize() of an object, alone or inside an array. unserialize() runs its __wakeup() and __destruct(). */
    public const OBJECT = '/^\s*(?:[OC]:\+?\d+:"|a:\+?\d+:\{(?s:.*)[;{][OC]:\+?\d+:")/';
    private const SHORTEST_OBJECT = 8;
    /** What such a text begins with, as it is or in base64. */
    private const OBJECT_STARTS = "OCaTQY \t\r\n";
    /** The same in base64: what it starts with. */
    private const ENCODED_OBJECT = '/^(?:Tz|Qz|YT)[A-Za-z0-9+\/_-]{8}/';
    /** Also a declaration put together out of character references: <!ENTITY % a "<!ENT&#x49;TY ..."> */
    private const EXTERNAL = '/<!ENTITY\s+(?:(?:%\s+)?[^\s>]+\s+(?:SYSTEM|PUBLIC)\s|%\s+[^\s>]+\s+(?:"[^"]*+&#|\'[^\']*+&#))/';
    /** Encodings that can write "<!ENTITY" in other letters. No real document uses them. */
    private const DISGUISED = '/<\?xml[^>]{0,200}?encoding\s*=\s*["\'][^"\'>]{0,40}?(?:utf-?7|java|c99)/i';

    /** @var list<Finding> */
    private array $found = [];
    private int $values = 0;
    private string $overflow = '';

    /** @return list<Finding> */
    public static function of(Facts $facts): array
    {
        $scan = new self();
        $scan->walk($facts->query, 'query', 0, self::ODATA);
        $scan->files($facts->files);
        foreach ($facts->bodies() as $body) {
            $scan->walk($body, 'body', 0, []);
        }
        foreach ($facts->cookies as $name => $value) {
            $scan->object($value, "cookie.$name");
        }
        $scan->object($facts->text, 'body');
        $scan->xml($facts->text, 'body');
        if ($scan->overflow !== '') {
            $scan->found[] = new Finding('oversized-input', 'body', $scan->overflow);
        }
        return $scan->found;
    }

    /** @param list<string> $harmless names that start with "$" and mean something else at this place */
    private function walk(mixed $node, string $where, int $depth, array $harmless): void
    {
        $this->values++;
        if ($depth > self::MOST_DEPTH || $this->values > self::MOST_VALUES) {
            $this->overflow = $depth > self::MOST_DEPTH ? 'too-deep' : 'too-many-values';
            return;
        }
        if (is_string($node)) {
            $this->text($node, $where);
            return;
        }
        if (!is_array($node)) {
            return;
        }
        $list = array_is_list($node);
        foreach ($node as $name => $value) {
            if (is_string($name) && str_contains($name, '$')) {
                $this->name($name, $where, $harmless);
            }
            if (is_string($value) && $depth < self::MOST_DEPTH && $this->values < self::MOST_VALUES && self::isNothing($value)) {
                $this->values++;
                continue; // most values end here, before their place is written out
            }
            $this->walk($value, $list ? "{$where}[$name]" : "$where.$name", $depth + 1, []);
            if ($this->overflow !== '') {
                return;
            }
        }
    }

    /** @param list<string> $harmless */
    private function name(string $name, string $where, array $harmless): void
    {
        if (preg_match(self::BRACKET, $name, $order) === 1) {
            $this->found[] = new Finding('nosql-operator', $where . '.' . strstr($name, '[', true), $order[1]);
        } elseif ($name[0] === '$' && !in_array($name, self::SCHEMA, true) && !in_array($name, $harmless, true)) {
            $this->found[] = new Finding('nosql-operator', $where, $name);
        }
    }

    private function text(string $text, string $where): void
    {
        if (strpbrk($text, Detect::SIGNS) !== false) {
            // a sentence that mentions a pattern is no pattern
            if (strpbrk($text, " \t\r\n") === false && Detect::regexRisk($text)) {
                $this->found[] = new Finding('regex-dos', $where, 'nested-quantifier');
            }
            if (Detect::xssRisk($text)) {
                $this->found[] = new Finding('xss', $where, 'script-markup');
            }
            $this->xml($text, $where);
        }
        $this->object($text, $where);
    }

    /** Has the text none of the signs that text() goes by? */
    private static function isNothing(string $text): bool
    {
        return strpbrk($text, Detect::SIGNS) === false && (strlen($text) < self::SHORTEST_OBJECT || !str_contains(self::OBJECT_STARTS, $text[0]));
    }

    private function object(string $text, string $where): void
    {
        $text = str_contains($text, '%') ? rawurldecode($text) : $text;
        if (strlen($text) < self::SHORTEST_OBJECT || !str_contains(self::OBJECT_STARTS, $text[0])) {
            return;
        }
        if (preg_match(self::ENCODED_OBJECT, $text) === 1) {
            $text = (string) base64_decode(strtr($text, '-_', '+/'));
        }
        // a pattern that gives up on a huge text must not read as "nothing found"
        if (preg_match(self::OBJECT, $text) !== 0) {
            $this->found[] = new Finding('unsafe-deserialization', $where, 'php-object');
        }
    }

    private function xml(string $text, string $where): void
    {
        if (!str_contains($text, '<')) {
            return;
        }
        $plain = str_contains($text, "\0") ? str_replace("\0", '', $text) : $text; // UTF-16
        if ((str_contains($plain, '<!ENTITY') && preg_match(self::EXTERNAL, $plain) !== 0) || preg_match(self::DISGUISED, substr($plain, 0, 256)) === 1) {
            $this->found[] = new Finding('xml-external-entity', $where, 'external-entity');
        }
    }

    /** @param list<\Wiqa\SentFile> $files */
    private function files(array $files): void
    {
        $reported = 0;
        foreach ($files as $file) {
            $this->text($file->name, "body.$file->field.filename");
            $stream = $file->stream();
            $detail = Upload::check($file->name, $file->type, $stream ?? '');
            if (is_resource($stream)) {
                fclose($stream);
            }
            if ($detail !== null && $reported++ < self::MOST_FILES_REPORTED) {
                $this->found[] = new Finding('malicious-upload', "body.$file->field", $detail);
            }
            $this->xmlFile($file);
        }
    }

    /**
     * What a file of XML declares before its first element, where alone entities can be declared. So a file is read no further
     * than that, and one that only writes about entities passes.
     */
    private function xmlFile(SentFile $file): void
    {
        $stream = $file->stream();
        if ($stream === null) {
            return;
        }
        $text = ltrim(self::moreOf($stream), self::MARK_OF_ORDER);
        $encoding = preg_match(self::FIRST_LINE, $text, $found) === 1 ? $found[0] : '';
        $declared = $encoding . self::declared($stream, $text);
        fclose($stream);
        if (strlen($declared) > self::LONGEST_DECLARATIONS) {
            $this->found[] = new Finding('xml-external-entity', "body.$file->field", 'external-entity');
        } else {
            $this->xml($declared, "body.$file->field");
        }
    }

    /** @param resource $stream */
    private static function moreOf(mixed $stream): string
    {
        return str_replace("\0", '', (string) stream_get_contents($stream, self::PIECE)); // UTF-16
    }

    /**
     * The document type of an XML text, or '': after any length of comments, and cut when it is too long to be one.
     *
     * @param resource $stream what comes after $text
     */
    private static function declared(mixed $stream, string $text): string
    {
        while (true) {
            $text = ltrim($text);
            $end = str_starts_with($text, '<!--') ? '-->' : (str_starts_with($text, '<?') ? '?>' : '');
            if ($end === '') {
                if (strlen($text) >= strlen('<!DOCTYPE') || ($more = self::moreOf($stream)) === '') {
                    break;
                }
                $text .= $more;
                continue;
            }
            $from = strlen($end) + 1; // "<!-->" does not end what it begins
            while (strlen($text) <= $from && ($more = self::moreOf($stream)) !== '') {
                $text .= $more;
            }
            while (($at = strpos($text, $end, min($from, strlen($text)))) === false) {
                $more = self::moreOf($stream);
                if ($more === '') {
                    return '';
                }
                $text = str_repeat(' ', $from) . substr($text, 1 - $from) . $more;
            }
            $text = substr($text, $at + strlen($end));
        }
        if (!str_starts_with($text, '<!DOCTYPE')) {
            return '';
        }
        while (preg_match(self::DOCUMENT_TYPE, $text, $whole) !== 1) {
            $more = strlen($text) > self::LONGEST_DECLARATIONS ? '' : self::moreOf($stream);
            if ($more === '') {
                return $text;
            }
            $text .= $more;
        }
        return $whole[0];
    }
}
