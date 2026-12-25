<?php

declare(strict_types=1);

/** The Rust engine, called through PHP's FFI. Only the comparison tools use it. */
final class Rust
{
    private \FFI $ffi;

    public function __construct(string $library)
    {
        $this->ffi = \FFI::cdef('uint8_t *wiqa_alloc(uint32_t); void wiqa_free(uint8_t *, uint32_t);
            uint8_t *wiqa_call_native(uint32_t, const uint8_t *, uint32_t, uint32_t *);
            void *wiqa_scan_new(const uint8_t *, uint32_t); void wiqa_scan_free(void *);
            uint8_t *wiqa_scan_step(void *, const uint8_t *, uint32_t, uint32_t, uint32_t *);', $library);
    }

    /** @param list<string> $args */
    public function call(int $op, array $args): string
    {
        $bytes = implode('', array_map(fn (string $arg): string => pack('V', strlen($arg)) . $arg, $args));
        $in = $this->ffi->wiqa_alloc(strlen($bytes));
        \FFI::memcpy($in, $bytes, strlen($bytes));
        $length = $this->ffi->new('uint32_t');
        $out = $this->ffi->wiqa_call_native($op, $in, strlen($bytes), \FFI::addr($length));
        $answer = \FFI::string($out, $length->cdata);
        $this->ffi->wiqa_free($in, strlen($bytes));
        $this->ffi->wiqa_free($out, $length->cdata);
        return $answer;
    }

    /**
     * An uploaded file in pieces.
     *
     * @param list<string> $pieces
     * @return string the class of what was found, or ''
     */
    public function upload(string $name, string $type, array $pieces): string
    {
        $bytes = implode('', array_map(fn (string $arg): string => pack('V', strlen($arg)) . $arg, ['file', 'f', $name, $type]));
        $in = $this->ffi->new('uint8_t[' . max(array_map(strlen(...), [$bytes, 'x', ...$pieces])) . ']');
        \FFI::memcpy($in, $bytes, strlen($bytes));
        $scan = $this->ffi->wiqa_scan_new($in, strlen($bytes));
        $length = $this->ffi->new('uint32_t');
        $found = '';
        foreach ([...$pieces, null] as $piece) {
            \FFI::memcpy($in, $piece ?? '', strlen($piece ?? ''));
            $out = $this->ffi->wiqa_scan_step($scan, $in, strlen($piece ?? ''), $piece === null ? 1 : 0, \FFI::addr($length));
            $answer = \FFI::string($out, $length->cdata);
            $this->ffi->wiqa_free($out, $length->cdata);
            if ($found === '' && $answer !== '') {
                $found = substr($answer, 4 + 7 + 4 + 1 + 4); // "finding", the field "f", then the class
            }
        }
        $this->ffi->wiqa_scan_free($scan);
        return $found;
    }
}
