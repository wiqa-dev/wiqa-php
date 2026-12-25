<?php

declare(strict_types=1);

namespace Wiqa\Report;

/** The monthly report for the owner of a site: one page in Arabic that needs no other file. The Node and Python packages make the same one. */
final class Page
{
    private const TOP = 8;
    private const NARROWEST = 2;
    private const KINDS = [
        'nosql-operator' => 'حقن أوامر MongoDB',
        'nosql-injection' => 'حقن أوامر MongoDB',
        'js-injection' => 'تشغيل كود جوه قاعدة البيانات',
        'regex-dos' => 'محاولة تعليق السيرفر',
        'xss' => 'زرع كود في الصفحات (XSS)',
        'sql-injection' => 'حقن أوامر SQL',
        'command-injection' => 'تشغيل أوامر على السيرفر',
        'path-traversal' => 'فتح ملفات ممنوعة',
        'ssrf' => 'استغلال السيرفر للوصول للشبكة الداخلية',
        'idor' => 'فتح بيانات مستخدم تاني',
        'brute-force' => 'تخمين باسوردات',
        'unsafe-deserialization' => 'بيانات بتشغّل كود',
        'template-injection' => 'كود جوه القوالب',
        'xml-external-entity' => 'XML بيقرا ملفات',
        'malicious-upload' => 'ملف مرفوع متنكر',
        'cross-site-request' => 'طلب من موقع تاني باسم المستخدم',
        'error-leak' => 'صفحة خطأ بتكشف تفاصيل',
        'misconfig' => 'إعداد خطر',
        'weak-password-hash' => 'تخزين باسوردات ضعيف',
        'jwt-misuse' => 'إعداد توكن ضعيف',
        'ban' => 'حظر مؤقت لعنوان',
    ];
    private const STYLE = <<<'CSS'
body{font-family:"Segoe UI",Tahoma,"Noto Sans Arabic",sans-serif;color:#14171c;max-width:760px;margin:40px auto;
padding:0 24px;line-height:1.7}
h1{font-size:26px;margin:0}.sub{color:#5b6470;margin:4px 0 28px}
.verdict{font-size:18px;border-inline-start:4px solid #0f7b5f;padding:8px 16px;background:#f1f7f4}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:28px 0}
.stat{border:1px solid #dfe3e8;border-radius:8px;padding:14px}.stat b{display:block;font-size:26px}
.stat span{color:#5b6470;font-size:13px}h2{font-size:18px;margin:32px 0 12px}
.row{display:grid;grid-template-columns:220px 1fr 70px;gap:12px;align-items:center;margin:6px 0;font-size:14px}
.name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.bar{background:#eef0f3;height:10px;border-radius:5px}
.bar i{display:block;height:100%;background:#0f7b5f;border-radius:5px}b{font-variant-numeric:tabular-nums}
.empty{color:#5b6470}footer{margin-top:40px;color:#5b6470;font-size:13px;border-top:1px solid #dfe3e8;padding-top:12px}
@media print{body{margin:0}}
CSS;

    public static function render(Summary $summary, string $site): string
    {
        [$year, $month] = explode('-', $summary->month);
        $label = "$month / $year";
        $site = self::text($site);
        [$attacks, $blocked] = [number_format($summary->attacks), number_format($summary->blocked)];
        [$attackers, $bans] = [number_format(count($summary->attackers)), number_format($summary->bans)];
        $verdict = $summary->attacks > 0
            ? "الشهر ده وقاء اتعامل مع $attacks محاولة على موقعك، ووقف منهم $blocked قبل ما يوصلوا للكود أو لقاعدة البيانات."
            : 'الشهر ده مفيش ولا محاولة هجوم اتسجلت على موقعك.';
        $days = $summary->days;
        ksort($days);
        [$kinds, $paths, $daily] = [self::bars($summary->kinds, self::KINDS), self::bars($summary->paths), self::bars($days)];
        $busiest = '';
        foreach (self::most($summary->days, 1) as $day => $count) {
            $busiest = "أكتر يوم: $day (" . number_format($count) . ' محاولة)';
        }
        $weak = implode('', array_map(
            static fn (int|string $kind): string => '<li>' . self::text(self::KINDS[$kind] ?? (string) $kind) . '</li>',
            array_keys($summary->weaknesses),
        ));
        $weak = $weak === '' ? '<li>مفيش.</li>' : $weak;
        $style = self::STYLE;
        return <<<HTML
<!doctype html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>تقرير وقاء: $site $label</title>
<style>
$style
</style></head><body>
<h1>تقرير الحماية الشهري</h1>
<p class="sub">$site · شهر $label</p>
<p class="verdict">$verdict</p>
<div class="stats">
<div class="stat"><b>$attacks</b><span>محاولة هجوم</span></div>
<div class="stat"><b>$blocked</b><span>اتوقفت</span></div>
<div class="stat"><b>$attackers</b><span>عنوان مختلف حاول</span></div>
<div class="stat"><b>$bans</b><span>عنوان اتحظر مؤقتًا</span></div>
</div>
<h2>نوع المحاولات</h2>
$kinds
<h2>أكتر الصفحات اللي اتهاجمت</h2>
$paths
<h2>المحاولات على مدار الشهر</h2>
$daily
<p class="sub">$busiest</p>
<h2>نقط ضعف في الكود محتاجة تتصلح</h2>
<ul>$weak</ul>
<footer>اتعمل بواسطة وقاء. التقرير فيه أعداد وأنواع بس: وقاء مبيسجلش اللي المهاجم كتبه ولا بيانات عملائك،
وكل ده فضل على السيرفر بتاعك.</footer>
</body></html>

HTML;
    }

    /**
     * @param array<string, int> $counts
     * @param array<string, string> $names
     */
    private static function bars(array $counts, array $names = []): string
    {
        if ($counts === []) {
            return '<p class="empty">مفيش.</p>';
        }
        $peak = max($counts);
        $rows = [];
        foreach (self::most($counts, self::TOP) as $key => $count) {
            $name = self::text($names[$key] ?? (string) $key);
            $width = max(self::NARROWEST, (int) round(100 * $count / $peak));
            $rows[] = "<div class=\"row\"><span class=\"name\">$name</span><span class=\"bar\"><i style=\"width:$width%\"></i></span><b>"
                . number_format($count) . '</b></div>';
        }
        return implode("\n", $rows);
    }

    /**
     * @param array<string, int> $counts
     * @return array<string, int> the highest, those of the same count in the order they came
     */
    private static function most(array $counts, int $top): array
    {
        arsort($counts);
        return array_slice($counts, 0, $top, true);
    }

    private static function text(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML401);
    }
}
