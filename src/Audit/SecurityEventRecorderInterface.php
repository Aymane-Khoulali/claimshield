<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

interface SecurityEventRecorderInterface
{
    /**
     * Records the event through sp_record_security_event, outside any business transaction.
     *
     * @throws \LogicException            if called while a transaction is open (roll back first)
     * @throws SecurityEventRecordingException if the event could not be stored (strict recorders)
     */
    public function record(SecurityEvent $event, RequestContext $request): void;
}
