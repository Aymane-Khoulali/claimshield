<?php

declare(strict_types=1);

namespace ClaimShield\Security;

final class ClaimAuthorizationPolicy
{
    public function canViewClaim(
        int $actorUserId,
        string $role,
        ?int $ownerUserId,
        ?int $activeAdjusterUserId
    ): bool {
        if ($actorUserId <= 0) {
            return false;
        }

        return match ($role) {
            'CUSTOMER' =>
                $ownerUserId !== null
                && $ownerUserId === $actorUserId,

            'ADJUSTER' =>
                $activeAdjusterUserId !== null
                && $activeAdjusterUserId === $actorUserId,

            'MANAGER' => true,

            default => false,
        };
    }

    public function canSubmitClaim(
        int $actorUserId,
        string $role,
        ?int $policyOwnerUserId
    ): bool {
        return $actorUserId > 0
            && $role === 'CUSTOMER'
            && $policyOwnerUserId !== null
            && $policyOwnerUserId === $actorUserId;
    }

    public function canAssessClaim(
        int $actorUserId,
        string $role,
        ?int $activeAdjusterUserId
    ): bool {
        return $actorUserId > 0
            && $role === 'ADJUSTER'
            && $activeAdjusterUserId !== null
            && $activeAdjusterUserId === $actorUserId;
    }

    public function canAssignAdjuster(
        int $actorUserId,
        string $role
    ): bool {
        return $actorUserId > 0 && $role === 'MANAGER';
    }

    public function canDecideClaim(
        int $actorUserId,
        string $role
    ): bool {
        return $actorUserId > 0 && $role === 'MANAGER';
    }
}
