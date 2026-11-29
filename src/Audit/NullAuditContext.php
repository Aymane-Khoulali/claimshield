<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

/**
 * No-op context used by default in controllers, so existing unit tests
 * that construct controllers without audit dependencies keep working.
 * requireAttribution() still fails closed.
 */
final class NullAuditContext implements AuditContextInterface
{
    public function beginRequest(RequestContext $request): void
    {
    }

    public function bindAuthenticatedUser(array $currentUser): void
    {
    }

    public function requireAttribution(): int
    {
        throw new AuditContextException('No audit context configured: critical write refused.');
    }

    public function clear(): void
    {
    }

    public function boundUserId(): ?int
    {
        return null;
    }
}
