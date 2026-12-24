<?php

declare(strict_types=1);

namespace Wiqa\Engine;

/** A statement that asks for more work than one request may cost. It is refused, never let through unread. */
final class TooMuch extends \RuntimeException
{
}
