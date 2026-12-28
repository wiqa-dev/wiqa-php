<?php

declare(strict_types=1);

namespace Wiqa\Door;

use Wiqa\Answer;
use Wiqa\Finding;
use Wiqa\State\Counts;
use Wiqa\Visit;

/** Everything before the app is asked: bans, requests from other sites, locked logins, and what the request says by itself. */
final class Door
{
    private const LOCKED_STATUS = 429;
    private const LOCKED = 'محاولات دخول غلط كتير. حاول تاني بعد {minutes} دقيقة. / Too many failed sign-in attempts. Try again in {minutes} minutes.';
    /** So many times the limit for one account may fail from one address over all accounts. */
    private const ALL_ACCOUNTS = 4;
    private const ONE = 'login';
    private const PROXY_HEADERS = ['cf-connecting-ip', 'x-forwarded-for', 'x-real-ip'];
    private const DAY = 86_400;

    /** Leaves the answer in the visit when the app is not to be asked. */
    public static function open(Visit $visit): void
    {
        $wiqa = $visit->wiqa;
        self::checkProxy($visit);
        $banned = $visit->blocks() ? $wiqa->bannedFor($visit->ip) : 0;
        if ($banned > 0) {
            $visit->answer = $wiqa->banned($banned, $visit);
            return;
        }
        self::checkOrigin($visit);
        if ($visit->facts->unread !== '') {
            $visit->notice(new Finding('oversized-input', 'body', $visit->facts->unread));
        }
        if ($visit->blocked() === null) {
            $locked = self::lockedFor($visit);
            if ($locked > 0) {
                $visit->answer = Answer::later(self::LOCKED_STATUS, 'login_locked_by_wiqa', self::LOCKED, $locked, $visit->reference());
                return;
            }
            foreach (Scan::of($visit->facts) as $finding) {
                if (!$wiqa->options->htmlFields->allow($visit->facts->path, $finding)) {
                    $visit->collect($finding);
                }
            }
        }
        if ($visit->blocked() !== null) {
            $visit->answer = $wiqa->refusal($visit->blocked(), $visit);
        }
    }

    /**
     * What became of a login. In block mode it was counted before the app was asked, so that many at once cannot all slip by; here
     * it is taken back when it did not fail.
     *
     * @param bool|null $worked null when the answer does not tell
     * @param bool $mistake could the answer be about another field of the form?
     */
    public static function countLogin(Visit $visit, ?bool $worked, bool $mistake = false): void
    {
        $counts = self::logins($visit);
        if ($counts === []) {
            return;
        }
        if ($mistake) {
            $counts = self::withoutCorrections($visit, $counts);
        }
        if (self::locks($visit)) {
            // a request that names several accounts does not say whose login worked
            $forgiven = $worked === true && count($counts) === 2;
            foreach ($counts as [$count, $name]) {
                $worked === false || $count->takeBack($name, $forgiven && $count->what === self::ONE);
            }
            $locked = $worked === false && max(array_map(static fn (array $one): int => $one[0]->remaining($one[1]), $counts)) > 0;
        } elseif ($worked === true) {
            // only this account's count: logging into an own account between guesses at others' must not start them anew
            count($counts) === 2 && $counts[1][0]->forgive($counts[1][1]);
            return;
        } else {
            $locked = $worked === false && in_array(true, array_map(static fn (array $one): bool => $one[0]->strike($one[1]), $counts), true);
        }
        if ($locked) {
            $visit->note(new Finding('brute-force', $visit->facts->path, $visit->blocks() ? 'login-locked' : 'would-lock-login'));
        }
    }

    /**
     * Secrets that were tried on an account before are a form that is being corrected: no guess at that account, only one more
     * for the address.
     *
     * @param list<array{Counts, string}> $counts
     * @return list<array{Counts, string}>
     */
    private static function withoutCorrections(Visit $visit, array $counts): array
    {
        $mark = Login::mark($visit->facts, Login::accounts($visit->facts) ?? [], $visit->wiqa->store->secret());
        if ($mark === '') {
            return $counts;
        }
        $tried = new Counts($visit->wiqa->store, 'form mistake', 1, $visit->wiqa->options->loginMinutes);
        return array_values(array_filter($counts, static function (array $one) use ($visit, $tried, $mark): bool {
            [$count, $name] = $one;
            if ($count->what !== self::ONE || $tried->strike("$name $mark")) {
                return true;
            }
            if (self::locks($visit)) {
                $count->takeBack($name, false);
            }
            return false;
        }));
    }

    /** Counts this login before it is tried. The seconds until the next one may be, or 0. */
    private static function lockedFor(Visit $visit): int
    {
        if (!self::locks($visit)) {
            return 0;
        }
        $counts = self::logins($visit);
        foreach ($counts as $i => [$count, $name]) {
            $seconds = $count->attempt($name);
            if ($seconds > 0) {
                foreach (array_slice($counts, 0, $i) as [$before, $its]) {
                    $before->takeBack($its, false);
                }
                return $seconds;
            }
        }
        return 0;
    }

    private static function locks(Visit $visit): bool
    {
        return $visit->blocks() && !$visit->spares('brute-force');
    }

    /**
     * What this login counts for: all of its address, and each account it names. Not the path: "/login", "/%6Cogin" and
     * "/login.php/x" may all lead to the same page.
     *
     * @return list<array{Counts, string}>
     */
    private static function logins(Visit $visit): array
    {
        $options = $visit->wiqa->options;
        $accounts = $options->loginLimit === 0 || $visit->ip === null ? null : Login::accounts($visit->facts);
        if ($accounts === null) {
            return [];
        }
        $all = new Counts($visit->wiqa->store, 'logins', $options->loginLimit * self::ALL_ACCOUNTS, $options->loginMinutes);
        $one = new Counts($visit->wiqa->store, self::ONE, $options->loginLimit, $options->loginMinutes);
        // what is only watched, on one path or in monitor mode, locks nobody out elsewhere
        $from = (self::locks($visit) ? '' : 'watched ') . $visit->ip;
        return [[$all, $from], ...array_map(static fn (string $account): array => [$one, "$from $account"], $accounts === [] ? [''] : $accounts)];
    }

    private static function checkOrigin(Visit $visit): void
    {
        $options = $visit->wiqa->options;
        $forged = $options->crossSite === 'off' ? null : CrossSite::check($visit->facts, $options->trustedOrigins);
        if ($forged === null) {
            return;
        }
        if ($options->crossSite === 'block' && $visit->blocks()) {
            $visit->collect($forged);
        } else {
            $visit->note($forged);
        }
    }

    /** Behind a proxy nobody told the app about, all visitors share one address, and a ban would hit them all. */
    private static function checkProxy(Visit $visit): void
    {
        [$options, $facts] = [$visit->wiqa->options, $visit->facts];
        if (($options->banAfter === 0 && $options->loginLimit === 0) || $options->clientIpHeader !== null || $facts->peer !== $facts->socket) {
            return;
        }
        $behind = array_values(array_filter(self::PROXY_HEADERS, static fn (string $name): bool => isset($facts->headers[$name])));
        if ($behind !== [] && $visit->wiqa->store->first('proxy', self::DAY)) {
            $visit->wiqa->say("wiqa: banAfter or loginLimit is set but requests seem to come through a proxy ({$facts->peer}), so every visitor shares one "
                . "address. Tell the framework about its trusted proxies, or set clientIpHeader to '{$behind[0]}'. Until then a ban may hit everyone.");
        }
    }
}
