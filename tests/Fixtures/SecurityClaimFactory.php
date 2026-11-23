<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Fixtures;

final class SecurityClaimFactory
{
    public static function ownedByCustomerA(): array
    {
        return [
            'id' => 1001,
            'customer_id' => 101,
            'assigned_adjuster_id' => 201,
            'status' => 'SUBMITTED',
        ];
    }

    public static function ownedByCustomerB(): array
    {
        return [
            'id' => 1002,
            'customer_id' => 102,
            'assigned_adjuster_id' => 202,
            'status' => 'SUBMITTED',
        ];
    }

    public static function reassignedClaim(): array
    {
        return [
            'id' => 1003,
            'customer_id' => 101,
            'assigned_adjuster_id' => 202,
            'previous_adjuster_id' => 201,
            'status' => 'UNDER_REVIEW',
        ];
    }
}
