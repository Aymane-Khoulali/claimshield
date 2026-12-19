<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

use RuntimeException;

/**
 * The audit context could not be established or verified.
 * Critical business writes must not continue when this is thrown.
 */
final class AuditContextException extends RuntimeException
{
}
