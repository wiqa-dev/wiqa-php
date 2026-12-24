<?php

declare(strict_types=1);

namespace Wiqa;

/** What each finding means, in Arabic, and how to fix it in PHP. */
final class Messages
{
    private const TEXT = [
        'sql-injection' => [
            'كلام اليوزر غيّر شكل جملة SQL نفسها. ده معناه إن الكود بيلزق كلام اليوزر في الـ SQL، والمهاجم يقدر يقرا أو يمسح أي داتا.',
            'استخدم bindings بدل ما تلزق النص: DB::select("... WHERE name = ?", [$name]) في Laravel، أو prepare و execute في PDO.',
        ],
        'oversized-input' => [
            'الطلب كبير أو متداخل زيادة عن اللي ينفع يتفحص كله.',
            'لو الطلب ده طبيعي عندك، قسّم الداتا على أكتر من طلب.',
        ],
    ];

    public static function explain(Finding $finding): string
    {
        [$text, $fix] = self::TEXT[$finding->kind] ?? ['', ''];
        return $text === '' ? '' : " | $text | الحل: $fix";
    }
}
