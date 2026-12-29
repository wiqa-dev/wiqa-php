<?php

return [
    // 'monitor' logs what it finds and changes nothing. 'block' stops the attack and answers 403.
    'mode' => env('WIQA_MODE', 'monitor'),

    // The text a blocked visitor sees. null keeps the default, in Arabic and English.
    'blockMessage' => null,

    // Called with (Wiqa\Finding $finding, string $path) for each finding: ['App\Alerts', 'wiqa'].
    'onFinding' => null,

    // One line of JSON per finding, for the monthly report: storage_path('logs/wiqa.jsonl').
    'eventsFile' => env('WIQA_EVENTS_FILE'),

    // Stop an address for banMinutes after so many requests with an attack in banMinutes. 0 is off.
    // Behind a proxy, tell Laravel about it first (trustProxies), or every visitor shares one address.
    'banAfter' => (int) env('WIQA_BAN_AFTER', 0),
    'banMinutes' => 15,
    // A file with a line per ban, for a firewall to read.
    'bansFile' => null,

    // Lock the login of one account from one address after so many failures in loginMinutes. 0 is off.
    'loginLimit' => (int) env('WIQA_LOGIN_LIMIT', 0),
    'loginMinutes' => 15,

    // In block mode, an error page that shows code or queries is replaced by a plain one.
    'hideErrors' => true,

    // A form sent here from another site with a visitor's cookies: 'log', 'block' or 'off'.
    'crossSite' => 'log',
    'trustedOrigins' => [], // 'https://pay.example.com'

    // Other sites the app may redirect to, though the visitor chose the address: 'accounts.example.com', '.example.com'.
    'redirectHosts' => [],

    // A field like role or balance saved as the visitor sent it: 'log', 'block' or 'off'.
    'massAssignment' => 'log',

    // Internal services that visitors may name, as host and port: '10.0.0.5:9100'.
    'internalHosts' => [],

    // Fields where people are meant to write HTML: ['/admin/posts' => ['content'], '/posts/*' => ['blocks.html']].
    'htmlFields' => [],

    // One path where everything is only logged, or only the named checks. "*" is one part of the path:
    // ['/webhooks/github' => 'monitor', '/admin/posts/*' => ['xss']].
    'paths' => [],

    // Links with a secret in them, for the log: what stands in the place of "*" is written as ***. Those after a word like
    // reset, verify or invite, and long random ones, are hidden already: ['/share/*'].
    'hidePaths' => [],

    // Judge PHP's own exec(), fopen(), curl_init(), mysqli_query()... where the classes of the app call them.
    'nativeCalls' => true,
];
