<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/**
 * Uploaded files: a file that is not what it claims to be, or that would run code when opened. Judged by its content.
 *   disguised: the name or type says image, PDF, audio, video or text, but the content is a web page with script, a program
 *              (MZ/ELF) or holds PHP code
 *   active-svg / active-html: script in an SVG, or in an HTML or XML file
 *   server-script / server-config: server code in a .php/.asp/.jsp file; .htaccess, web.config
 * A real photo, a PDF, a PNG renamed .jpg, a CSV, a Word file, plain text and plain drawings pass. The same rules as
 * src/upload.rs of the Rust engine.
 */
final class Upload
{
    private const IMAGE = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'bmp', 'ico', 'tif', 'tiff', 'heic', 'avif'];
    private const DOCUMENT = ['pdf', 'txt', 'csv', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'odt', 'ods', 'rtf'];
    private const MEDIA = ['mp3', 'mp4', 'm4a', 'wav', 'ogg', 'webm', 'mov', 'avi', 'mkv', 'aac', 'flac'];
    private const PASSIVE_TYPES = '~^(?:image/|audio/|video/|application/pdf|text/plain|text/csv)~';
    private const SERVER_SCRIPT = ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'phar', 'pht', 'asp', 'aspx', 'ashx', 'asmx', 'jsp',
        'jspx', 'cgi'];
    private const SERVER_CONFIG = ['.htaccess', 'web.config', '.user.ini'];
    private const MARKUP = ['html', 'htm', 'xhtml', 'xht', 'shtml', 'xml', 'xsl', 'xslt'];
    private const MARKUP_TYPES = '~text/html|application/xml|text/xml|application/xhtml\+xml|text/xhtml\+xml~';
    /** What a page or drawing starts with, and what else a browser takes for a page when it sniffs a file with a wrong type. */
    private const PAGE_START = '~^(?:<!doctype|<html|<script|<svg|<\?xml|<iframe|<body|<head|<meta|<object|<embed)~i';
    private const SNIFFED_START = '~^<(?:!--|h1|div|font|table|a|style|title|b|br|p)[ \t\n\r\f>/]~i';
    private const START_WITHIN = 2048;
    /** "<?" and "<?php" and "<?=" run; "<?xml" does not. */
    private const SERVER_CODE = '~<%|<jsp:|<\?(?!xml|<|x<|xm<)|<\?xml(?=[a-z0-9_])~i';
    private const BLANK_OR_END = '(?=[\t-\r \xA0]|\z)';
    private const TAG_KEPT = 14;
    private const PIECE = 1_048_576;
    /** The end of a piece is read again with the next one: no tag looked for is longer. */
    private const OVERLAP = 32;
    /** A page or drawing is read whole. A bigger one is refused, never let through half read. */
    private const MOST_MARKUP = 32_000_000;
    private const BLANKS = "\t\n\v\f\r \xA0";

    private readonly bool $server;
    private readonly bool $image;
    private readonly bool $passive;
    private readonly bool $sniffable;
    private readonly string $markup;
    private readonly bool $config;

    private function __construct(string $name, string $type)
    {
        $parts = explode('/', strtr($name, '\\', '/'));
        // "shell.php\0.jpg" is written as shell.php by some systems
        $base = rtrim(strtolower(explode("\0", end($parts), 2)[0]), '. ');
        $extension = str_contains($base, '.') ? substr((string) strrchr($base, '.'), 1) : '';
        $type = strtolower(trim($type));
        $this->config = in_array($base, self::SERVER_CONFIG, true);
        $this->server = in_array($extension, self::SERVER_SCRIPT, true);
        $this->markup = match (true) {
            $extension === 'svg' || str_contains($type, 'svg') => 'active-svg',
            in_array($extension, self::MARKUP, true) || preg_match(self::MARKUP_TYPES, $type) === 1 => 'active-html',
            default => '',
        };
        $image = in_array($extension, self::IMAGE, true);
        $media = in_array($extension, self::MEDIA, true);
        $this->passive = $this->markup === '' && ($image || $media || in_array($extension, self::DOCUMENT, true)
            || preg_match(self::PASSIVE_TYPES, $type) === 1);
        $this->image = $image && $this->passive;
        $this->sniffable = $this->passive && ($image || $media || $extension === 'pdf');
    }

    /**
     * @param string $name as the user sent it
     * @param string $type the type the user says it has
     * @param resource|string $content a stream at its start, or the content itself
     * @return string|null the class of what was found
     */
    public static function check(string $name, string $type, mixed $content): ?string
    {
        $file = new self($name, $type);
        if ($file->config) {
            return 'server-config';
        }
        if (!$file->server && !$file->passive && $file->markup === '') {
            return null;
        }
        return is_string($content) ? $file->judge(static function () use (&$content): string {
            [$piece, $content] = [$content, ''];
            return $piece;
        }) : $file->judge(static fn (): string => (string) stream_get_contents($content, self::PIECE));
    }

    /** @param \Closure(): string $read the next piece, '' at the end */
    private function judge(\Closure $read): ?string
    {
        $piece = $read();
        if ($this->sniffable && (str_starts_with($piece, 'MZ') || str_starts_with($piece, "\x7fELF"))) {
            return 'disguised';
        }
        // browsers read UTF-16 markup, which a search for bytes would miss
        $order = match (true) {
            str_starts_with($piece, "\xFF\xFE"), preg_match('/^<\0.\0/s', $piece) === 1 => 'v',
            str_starts_with($piece, "\xFE\xFF"), preg_match('/^\0<\0./s', $piece) === 1 => 'n',
            default => '',
        };
        $next = $order === '' ? $read : self::letters($read, $piece, $order);
        $text = $order === '' ? $piece : $next();
        $page = $this->markup !== '' || ($this->passive && $this->opensPage($text));
        $whole = $page ? $text : '';
        $kept = '';
        while (true) {
            $piece = $next();
            $found = $this->code($kept . $text, $piece === '');
            if ($found !== null) {
                return $found;
            }
            if ($piece === '') {
                break;
            }
            if ($page && strlen($whole .= $piece) > self::MOST_MARKUP) {
                return $this->markup === '' ? 'disguised' : $this->markup;
            }
            $kept = substr($kept . $text, -self::OVERLAP);
            $text = $piece;
        }
        return $page && Markup::runs($whole) ? ($this->markup === '' ? 'disguised' : $this->markup) : null;
    }

    /**
     * UTF-16 as one byte per character: a letter beyond the first 256 is one that means nothing here.
     *
     * @param \Closure(): string $read
     * @return \Closure(): string
     */
    private static function letters(\Closure $read, string $first, string $order): \Closure
    {
        $held = $first;
        $begun = false;
        return static function () use ($read, $order, &$held, &$begun): string {
            $bytes = $held;
            $held = '';
            while (strlen($bytes) < 2 && ($more = $read()) !== '') {
                $bytes .= $more;
            }
            if (strlen($bytes) % 2 === 1) {
                $held = strlen($bytes) > 1 ? $bytes[-1] : '';
                $bytes = substr($bytes, 0, -1);
            }
            $text = '';
            foreach (str_split($bytes, self::OVERLAP << 10) as $some) {
                foreach (unpack("$order*", $some) ?: [] as $unit) {
                    $text .= $unit < 0x100 ? chr($unit) : ($unit === 0xFEFF && !$begun ? ' ' : "\xFF");
                    $begun = $begun || ($unit !== 0xFEFF && $unit > 0x20 && $unit !== 0xA0);
                }
            }
            return $text;
        };
    }

    private function opensPage(string $text): bool
    {
        $mark = strspn($text, "\xEF\xBB\xBF" . self::BLANKS, 0, 3);
        $blank = $mark < 3 ? $mark : 3 + strspn($text, self::BLANKS, 3);
        if ($blank >= self::START_WITHIN) {
            return false;
        }
        $start = substr($text, $blank, self::TAG_KEPT);
        return preg_match(self::PAGE_START, $start) === 1 || ($this->sniffable && preg_match(self::SNIFFED_START, $start) === 1);
    }

    /** Server code in the text. Unless it is the $last, what stands at its very end is left for the next look. */
    private function code(string $text, bool $last): ?string
    {
        if (!$last) {
            $text .= "\xFF"; // no tag ends here yet
        }
        if ($this->server && preg_match(self::SERVER_CODE, $last ? $text : substr($text, 0, -5) . '<', $found, PREG_OFFSET_CAPTURE) !== 0) {
            return 'server-script';
        }
        if (!$this->passive) {
            return null;
        }
        // PHP needs the space, so it is never there by chance in a photo; it runs if the server includes the file
        if (preg_match('~<\?php' . self::BLANK_OR_END . '~i', $text) !== 0
            || ($this->image && preg_match('~<script(?:>|' . self::BLANK_OR_END . ')~i', $text) !== 0)) {
            return 'disguised';
        }
        for ($at = strpos($text, '<?='); $at !== false; $at = strpos($text, '<?=', $at + 3)) {
            $tag = substr($text, $at + 1, self::TAG_KEPT);
            $ends = $at + 1 + strlen($tag) === strlen($text);
            $cut = strcspn($tag, '<');
            if (($last || !$ends) && self::shortEcho(substr($tag, 2, $cut - 2), $cut === self::TAG_KEPT, $ends && $cut === strlen($tag))) {
                return 'disguised';
            }
        }
        return null;
    }

    /**
     * "<?=`id`?>" runs like "<?php". Three characters do turn up in a photo by chance (one 5 MB photo in three), so what
     * follows has to be something PHP runs: a request variable, a command in backquotes, or readable text with a call or a
     * variable that goes on for twelve characters or ends in "?>". By chance: about one photo in a hundred thousand.
     */
    private static function shortEcho(string $code, bool $goesOn, bool $last): bool
    {
        $code = ltrim($code, " \t\n\r");
        if (preg_match('/^\$(?:_[a-z]{3}|globals)/i', $code) === 1) {
            return true;
        }
        $run = (string) preg_replace('/[^\x20-\x7E\t\n\r].*/s', '', $code);
        if (preg_match('/^`[^`]{2,}`/', $run) === 1) {
            return true;
        }
        $end = strpos($run, '?>');
        $goesOn = $goesOn || ($last && strlen($run) > 3);
        $end = $end === false && $goesOn && $run === $code ? strlen($run) : $end;
        return $end !== false && strpbrk(substr($run, 0, $end), '$(`') !== false;
    }
}
