<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Fixtures\Audit;

use ClaimShield\Audit\AuditContextException;
use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Audit\RequestContext;

/** Test double recording the lifecycle calls in order. */
final class SpyAuditContext implements AuditContextInterface
{
    /** @var list<string> */
    public array $calls = [];
    private ?int $bound = null;

    public function beginRequest(RequestContext $request): void
    {
        $this->calls[] = 'begin';
        $this->bound = null;
    }

    public function bindAuthenticatedUser(array $currentUser): void
    {
        $this->calls[] = 'bind:' . $currentUser['id'];
        $this->bound = $currentUser['id'];
    }

    public function requireAttribution(): int
    {
        return $this->bound ?? throw new AuditContextException('not bound');
    }

    public function clear(): void
    {
        $this->calls[] = 'clear';
        $this->bound = null;
    }

    public function boundUserId(): ?int
    {
        return $this->bound;
    }
}
