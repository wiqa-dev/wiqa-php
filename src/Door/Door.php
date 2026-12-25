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

    /** Counts a login that failed, or forgives the ones before it. $worked: null when the answer does not tell. */
    public static function countLogin(Visit $visit, ?bool $worked): void
    {
        $account = $worked === null || $visit->wiqa->options->loginLimit === 0 ? null : Login::account($visit->facts);
        if ($account === null || $visit->ip === null) {
            return;
        }
        [$one, $all] = self::counts($visit);
        [$name, $place] = self::names($visit, $account);
        if ($worked) {
            // only this account's count: logging into an own account between guesses at others' must not start them anew
            if ($account !== '') {
                $one->forgive($name);
            }
            return;
        }
        $locked = $one->strike($name);
        if ($all->strike($place) || $locked) {
            $visit->note(new Finding('brute-force', $visit->facts->path, $visit->blocks() ? 'login-locked' : 'would-lock-login'));
        }
    }

    private static function lockedFor(Visit $visit): int
    {
        if ($visit->wiqa->options->loginLimit === 0 || !$visit->blocks() || $visit->spares('brute-force') || $visit->ip === null) {
            return 0;
        }
        $account = Login::account($visit->facts);
        if ($account === null) {
            return 0;
        }
        [$one, $all] = self::counts($visit);
        [$name, $place] = self::names($visit, $account);
        return max($one->remaining($name), $all->remaining($place));
    }

    /** @return array{Counts, Counts} for one account, and for all from one address */
    private static function counts(Visit $visit): array
    {
        $options = $visit->wiqa->options;
        return [
            new Counts($visit->wiqa->store, 'login', $options->loginLimit, $options->loginMinutes),
            new Counts($visit->wiqa->store, 'logins', $options->loginLimit * self::ALL_ACCOUNTS, $options->loginMinutes),
        ];
    }

    /** @return array{string, string} */
    private static function names(Visit $visit, string $account): array
    {
        $place = "$visit->ip {$visit->facts->path}";
        return [$account === '' ? $place : "$place $account", $place];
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
