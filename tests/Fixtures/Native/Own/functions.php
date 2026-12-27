<?php

declare(strict_types=1);

namespace Wiqa\Tests\Fixtures\Native\Own;

// $http_response_header in a comment is nothing to go by

/** The app's own function of this name, in a file that is read later. */
function exec(string $line): string
{
    return "own $line";
}
