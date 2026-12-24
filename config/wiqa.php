<?php

return [
    // 'monitor' logs what it finds and changes nothing. 'block' stops the attack and answers 403.
    'mode' => env('WIQA_MODE', 'monitor'),

    // The text a blocked visitor sees. null keeps the default, in Arabic and English.
    'blockMessage' => null,

    // Called with (Wiqa\Finding $finding, string $path) for each finding: ['App\Alerts', 'wiqa'].
    'onFinding' => null,
];
