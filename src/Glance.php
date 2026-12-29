<?php

declare(strict_types=1);

namespace Wiqa;

use Wiqa\Engine\Text;

/**
 * Tells in a moment that nothing the user sent can stand in a plain statement ("select * from users where id = ?") in a way
 * that changes it. Inputs makes dozens of forms of every text to find that out, and PHP would do it again in every request.
 *
 * "No" is certain, and "maybe" is judged by Sql with all the forms, so this only ever saves work. Why it is certain: a form
 * that changes a statement holds a sign or a keyword of it and something beside that. Those pairs are looked for in the texts
 * as they were sent and decoded, of which every form is either a part that begins at a certain place, or a whole that is
 * made here too. GlanceTest and tools/glance.php hold it against the whole check.
 */
final class Glance extends Sent
{
    private const MOST_BYTES = 65_536;
    private const MOST_TEXTS = 2_000;
    private const MOST_DECODING = 2;
    private const KEYWORDS = 'or|and|not|union|select|insert|update|delete|drop|exec|execute|sleep|benchmark|waitfor|having|order|group|limit|offset|like|null|into|from|where';
    /** Quoted names that are a word of SQL, which a text in quotes may be on purpose. */
    private const WORDS = self::KEYWORDS . '|xor|is|in|i?like|rlike|regexp|glob|match|between|div|mod|collate';
    /** Names, numbers, places for values and plain quoted names. Any other statement is judged with all the forms. */
    private const STATEMENT = '~^(?:[\w\s()=<>*?,.:@]++|(?<![\w"\'`:@])(["\'`])(?!(?:' . self::WORDS . ')\1)\w++\1(?![\w"\'`:@]))*+;?\s*+$~D';
    /**
     * What a form that changes the statement holds at least one of: a sign or a quote with what is beside it, or a keyword
     * with what is beside it. SqlGuard leaves out signs alone, and one word alone changes nothing.
     */
    private const PAIR = '~(?=([^\s()=<>*?,.]\s*+[()=<>*?,.;]|[()=<>*?,.]\s*+[^\s()=<>*?,.]|["\'`]\s++[^\s]|[^\s]\s++["\'`]'
        . '|["\'`](?:' . self::WORDS . ')|(?:' . self::WORDS . ')["\'`]'
        . '|(?:' . self::KEYWORDS . ')(?!\w)\s*+\S|\S\s*+(?<!\w)(?:' . self::KEYWORDS . ')))~';
    /** Arabic letters stay Arabic in every spelling: a form that holds one is in no plain statement. */
    private const ARABIC = '/\xD8[\xA7-\xBF]|\xD9[\x81-\x88]/';
    /** Letters that other letters become in upper or lower case, and that are ASCII then. */
    private const CASED = '/\xC3\x9F|\xC4[\xB0\xB1]|\xC5\xBF|\xE1\xBA|\xE2\x84\xAA|\xEF\xAC/';
    private const BLANKS = " \t\r\n";
    private const MARK = "\x01";

    private const SIGNS = '()=<>*?,.;:@"\'`';
    private const KEYWORD_ENDS = '~(?=(' . self::KEYWORDS . ')(?!\w)\s*+(\S))~';
    private const KEYWORD_BEGINS = '~(\S)(?=\s*+(?<!\w)(' . self::KEYWORDS . '))~';
    /** What the essence is without, beside a sign. */
    private const BESIDE_LINE = '~[()=<>*?,.;:@"\'`]\s*+_|_\s*+[()=<>*?,.;:@"\'`]~';
    /** Texts with one of these are read one by one: a tag or a backslash that goes brings together what stood apart. */
    private const APART = '\\<';
    private const DROPPED = '/[\s\0_\x80-\xFF]++/';
    private const MOST_NESTED = 200;
    private const MAY_BE_BASE64 = '~[A-Za-z0-9+/_=-]{8,}+~';
    private const MOST_BASE64 = 100;

    /** @var list<string> all that was sent */
    private array $sent = [];
    /** How many of them parts and wholes were made of. */
    private int $taken = 0;
    /** All texts at once without what the forms change, or false when that does not tell enough. */
    private string|false|null $essence = null;
    /** The texts as sent and decoded, each after a MARK, in lower case: a form may be any part of them that may begin where it does. */
    private string $parts = self::MARK;
    /** @var array<string, true> forms that an app uses whole or not at all, in lower case */
    private array $wholes = [];
    /** @var array<string, int> */
    private array $read = [];
    private bool $ticked = false;

    /** Could anything that was sent change this statement? False is certain. */
    public function mayChange(string $sql): bool
    {
        if ($this->overflow !== '') {
            return true;
        }
        $sql = strtolower($sql);
        if (preg_match(self::STATEMENT, $sql) !== 1) {
            return true;
        }
        return $this->mayHold($sql) && (preg_match_all(self::PAIR, $sql, $pairs, PREG_OFFSET_CAPTURE) === false || $this->holds($sql, $pairs[1]));
    }

    /** @param list<array{string, int}> $pairs */
    private function holds(string $sql, array $pairs): bool
    {
        for (; $this->taken < count($this->sent); $this->taken++) {
            $this->take($this->sent[$this->taken], 0);
        }
        if ($this->overflow !== '' || ($this->ticked && str_contains($sql, '`'))) {
            return true;
        }
        foreach ($this->wholes as $whole => $_) {
            if (str_contains($sql, (string) $whole)) {
                return true;
            }
        }
        foreach ($pairs as [$pair, $at]) {
            for ($place = strpos($this->parts, $pair); $place !== false; $place = strpos($this->parts, $pair, $place + 1)) {
                if ($this->mayBegin($place, $sql, $at, $at + strlen($pair))) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The first look, at all texts at once: is a sign, a quote or a keyword of the statement in them with what is beside it? */
    private function mayHold(string $sql): bool
    {
        $essence = $this->essence ??= $this->essence();
        if ($essence === false || (str_contains($sql, '`') && str_contains($essence, '`')) || (str_contains($sql, '_') && preg_match(self::BESIDE_LINE, $sql) !== 0)) {
            return true;
        }
        $bare = (string) preg_replace(self::DROPPED, '', $sql);
        $last = strlen($bare) - 1;
        for ($at = strcspn($bare, self::SIGNS); $at <= $last; $at += 1 + strcspn($bare, self::SIGNS, $at + 1)) {
            if (($at > 0 && str_contains($essence, $bare[$at - 1] . $bare[$at])) || ($at < $last && str_contains($essence, $bare[$at] . $bare[$at + 1]))) {
                return true;
            }
        }
        foreach ([self::KEYWORD_ENDS, self::KEYWORD_BEGINS] as $beside) {
            if (preg_match_all($beside, $sql, $found) === false) {
                return true;
            }
            foreach ($found[1] as $i => $first) {
                if (str_contains($essence, trim($first . $found[2][$i], '_'))) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Every form of a text that a plain statement can hold is a part of this, but for the blanks and "_" that both are without:
     * what decodes one text decodes them all in a row, since none reaches over a MARK.
     */
    private function essence(): string|false
    {
        $readings = [self::MARK . implode(self::MARK, $this->sent) . self::MARK];
        if (strlen($readings[0]) > self::MOST_BYTES) {
            return false;
        }
        for ($first = 0, $level = 0; $level < self::MOST_DECODING; $level++) {
            $end = count($readings);
            foreach (array_slice($readings, $first) as $reading) {
                array_push($readings, ...self::unescaped($reading));
            }
            $first = $end;
        }
        $nested = 0;
        foreach ($readings as $reading) {
            $nested = max($nested, substr_count($reading, '[') + substr_count($reading, '{'));
        }
        if ($nested > self::MOST_NESTED) {
            return false;
        }
        foreach ($nested > 0 ? array_slice($readings, $first) : [] as $reading) {
            if (self::unescaped($reading) !== []) {
                return false; // what JSON holds is decoded again
            }
        }
        $essence = '';
        foreach (array_unique($readings) as $reading) {
            if (strpbrk($reading, self::APART) !== false || self::holdsBase64($reading)) {
                return false;
            }
            if (preg_match('/[\x80-\xFF]/', $reading) === 1) {
                if (preg_match('//u', $reading) !== 1 || preg_match(self::CASED, $reading) === 1) {
                    return false;
                }
                $reading = Spelling::changed(Spelling::ascii($reading), 1);
            }
            $bare = strtolower((string) preg_replace(self::DROPPED, '', $reading));
            $essence .= strpbrk($bare, '\'"`') === false ? $bare : $bare . strrev($bare);
        }
        return $essence;
    }

    /** @return list<string> what it may have been encoded from, when that is another text */
    private static function unescaped(string $text): array
    {
        $forms = [];
        if (strpbrk($text, '%+') !== false && ($form = urldecode($text)) !== $text) {
            $forms[] = $form;
        }
        if (str_contains($text, '&') && ($form = html_entity_decode($text, ENT_QUOTES | ENT_HTML5)) !== $text) {
            $forms[] = $form;
        }
        return $forms;
    }

    /** Does anything in it decode to a text? Then that one is to be read too. */
    private static function holdsBase64(string $text): bool
    {
        if (preg_match_all(self::MAY_BE_BASE64, $text, $found) > self::MOST_BASE64) {
            return true;
        }
        foreach ($found[0] as $one) {
            $bytes = (string) base64_decode(strtr($one, '-_', '+/')); // of a few letters hardly any are a text
            if (preg_match('/[\x00-\x08\x0E-\x1F]/', $bytes) === 0 && preg_match('//u', $bytes) === 1) {
                return true;
            }
        }
        return false;
    }

    /** Does a form begin at this place of the texts, or before it with nothing but what the statement holds there too? */
    private function mayBegin(int $place, string $sql, int $at, int $end): bool
    {
        while (true) {
            $sign = $this->parts[$place];
            $before = $this->parts[$place - 1];
            if (str_contains(self::MARK . ",;|&0@+$\v\f\0", $before) || (str_contains('\'"`', $sign) && $this->isFirstQuote($place))) {
                return true;
            }
            if (str_contains(self::BLANKS, $before)) {
                $solid = $place - 1;
                while (str_contains(self::BLANKS, $this->parts[$solid])) {
                    $solid--;
                }
                // a text is parted at its lines, and at its blanks too, but such a part holds none
                if (str_contains(self::MARK . ",;|&\v\f\0", $this->parts[$solid]) || strpbrk(substr($this->parts, $solid, $place - $solid), "\r\n") !== false || strcspn($sql, self::BLANKS, $at, $end - $at) === $end - $at) {
                    return true;
                }
            }
            if ($at === 0 || $sql[$at - 1] !== $before) {
                return false;
            }
            $place--;
            $at--;
        }
    }

    /** From its first quote on a text is a form of its own. */
    private function isFirstQuote(int $place): bool
    {
        $start = (int) strrpos($this->parts, self::MARK, $place - strlen($this->parts));
        return $start + strcspn($this->parts, '\'"`', $start) === $place;
    }

    protected function number(int|float $sent): void
    {
        // no number holds what a plain statement could be changed by
    }

    protected function text(string $sent, int $decoded): void
    {
        if ($decoded > 0) {
            $this->take($sent, $decoded);
        } elseif ($sent !== '') {
            $this->sent[] = $sent;
            $this->essence = null;
        }
    }

    private function take(string $sent, int $decoded): void
    {
        $length = strlen($sent);
        $isWord = strspn($sent, Text::WORD) === $length;
        if (($isWord && $length < Inputs::SHORTEST_BASE64) || $this->overflow !== '') {
            return; // one word changes nothing
        }
        $text = $isWord ? $sent : Inputs::trimmed($sent);
        if ($text === '' || ($this->read[$text] ?? PHP_INT_MAX) <= $decoded) {
            return;
        }
        $this->read[$text] = $decoded;
        if (strlen($this->parts) + $length > self::MOST_BYTES || count($this->read) > self::MOST_TEXTS) {
            $this->overflow = 'too-much-text';
            return;
        }
        if (strspn($text, Text::WORD) === strlen($text)) {
            foreach (Inputs::decoded($text) as $form) {
                $this->take($form, $decoded + 1); // base64 looks like a word
            }
            return;
        }
        foreach (self::readings($text) as $reading) {
            $this->reading($reading, $decoded);
        }
    }

    /** @return list<string> the text, and all it may have been encoded from */
    private static function readings(string $text): array
    {
        $readings = [$text];
        for ($i = 0, $level = 0; $level < self::MOST_DECODING; $level++) {
            for ($end = count($readings); $i < $end; $i++) {
                if (!Inputs::isEncoded($readings[$i])) {
                    continue;
                }
                foreach (Inputs::decoded($readings[$i]) as $form) {
                    $form = Inputs::trimmed($form);
                    if ($form !== '' && !in_array($form, $readings, true)) {
                        $readings[] = $form;
                    }
                }
            }
        }
        return $readings;
    }

    private function reading(string $text, int $decoded): void
    {
        $this->parts .= strtolower($text) . self::MARK;
        $this->ticked = $this->ticked || str_contains($text, '`');
        $this->json($text, $decoded);
        if (str_contains($text, '\\')) {
            $this->whole($form = Inputs::trimmed(stripslashes($text)));
            $this->json($form, $decoded);
        }
        if (str_contains($text, '<')) {
            $this->whole($form = Inputs::trimmed(strip_tags($text)));
            $this->json($form, $decoded);
            $this->whole(trim((string) preg_replace('/<[^>]*+>/', ' ', $text)));
        }
        if (preg_match('/[\x80-\xFF]/', $text) === 1) {
            $this->spelled($text);
            return;
        }
        $this->whole($text);
        if (strpbrk($text, " \t\r\n\v\f") !== false) {
            $words = preg_split('/\s+/', $text, -1, PREG_SPLIT_NO_EMPTY);
            foreach ([' ', '', '_'] as $between) { // a plain statement holds none of the others
                $this->whole(implode($between, $words));
            }
        }
        if (strpbrk($text, '\'"`') !== false) {
            $this->whole(trim(strrev($text)));
        }
    }

    /** A text with letters beyond ASCII is in no plain statement as it is, but may be in another spelling. */
    private function spelled(string $text): void
    {
        if (preg_match(self::ARABIC, strpbrk($text, '\'"`') ?: $text) === 1) {
            return; // so does the part from the first quote on, the only one that is a form without what is before it
        }
        // what is no UTF-8 becomes a sign that they put for it
        if ((preg_match(self::CASED, $text) === 1 || preg_match('//u', $text) !== 1) && function_exists('mb_strtolower')) {
            $this->whole(Inputs::trimmed(mb_strtolower($text, 'UTF-8')));
            $this->whole(Inputs::trimmed(mb_strtoupper($text, 'UTF-8')));
        }
        $words = preg_split('/\s+/u', $text, -1, PREG_SPLIT_NO_EMPTY);
        foreach ($words === false || count($words) < 2 ? [] : [' ', '', '_'] as $between) {
            $this->whole(implode($between, $words));
        }
        $plain = Spelling::ascii($text);
        foreach ([$plain, Spelling::changed($text, 1), Spelling::changed($plain, 1)] as $form) {
            if ($form !== $text) {
                $this->whole(trim($form));
                $this->whole(trim((string) strpbrk($form, '\'"`')));
            }
        }
    }

    private function whole(string $form): void
    {
        if ($form !== '' && preg_match('/[\x80-\xFF]/', $form) === 0 && strspn($form, Text::WORD) < strlen($form)) {
            $this->wholes[strtolower($form)] = true;
        }
    }

    private function json(string $text, int $decoded): void
    {
        if ($decoded >= self::MOST_DECODING || $text === '' || ($text[0] !== '{' && $text[0] !== '[')) {
            return;
        }
        $parsed = json_decode($text, true, self::MOST_DEPTH, JSON_BIGINT_AS_STRING);
        if (json_last_error() === JSON_ERROR_DEPTH) {
            $this->overflow = 'too-deep';
        } else {
            $this->walk($parsed, 0, $decoded + 1);
        }
    }
}
