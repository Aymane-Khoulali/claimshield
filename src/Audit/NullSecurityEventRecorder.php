<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

/** Records nothing. Default for controllers constructed without audit dependencies (existing tests). */
final class NullSecurityEventRecorder implements SecurityEventRecorderInterface
{
    public function record(SecurityEvent $event, RequestContext $request): void
    {
    }
}
