<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

use RuntimeException;

/** The security event could not be stored. Message never contains event data. */
final class SecurityEventRecordingException extends RuntimeException
{
}
