<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Fixtures\Audit;

use ClaimShield\Audit\RequestContext;
use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Audit\SecurityEventRecorderInterface;
use Throwable;

/** Test double: keeps recorded events in memory, or throws a configured failure. */
final class SpySecurityEventRecorder implements SecurityEventRecorderInterface
{
    /** @var list<SecurityEvent> */
    public array $events = [];

    public function __construct(private readonly ?Throwable $failure = null)
    {
    }

    public function record(SecurityEvent $event, RequestContext $request): void
    {
        if ($this->failure !== null) {
            throw $this->failure;
        }

        $this->events[] = $event;
    }

    /** @return list<string> */
    public function types(): array
    {
        return array_map(static fn (SecurityEvent $event): string => $event->type()->value, $this->events);
    }
}
