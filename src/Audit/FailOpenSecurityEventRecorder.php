<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

use Closure;
use LogicException;

/**
 * Controlled fail-open policy for NON-critical telemetry (login, logout, CSRF, 401/403 events).
 *
 * If storing the event fails, the request continues and a sanitized operational line is
 * written: event type, request id and SQLSTATE only. Never the identifier, password,
 * session id, CSRF token or details.
 *
 * Programming errors (recording inside a transaction) are NOT swallowed.
 */
final class FailOpenSecurityEventRecorder implements SecurityEventRecorderInterface
{
    private readonly Closure $logger;

    public function __construct(
        private readonly SecurityEventRecorderInterface $inner,
        ?callable $logger = null
    ) {
        $this->logger = $logger !== null
            ? Closure::fromCallable($logger)
            : static fn (string $line): bool => error_log($line);
    }

    public function record(SecurityEvent $event, RequestContext $request): void
    {
        try {
            $this->inner->record($event, $request);
        } catch (LogicException $programmingError) {
            throw $programmingError;
        } catch (\Throwable $failure) {
            $code = $failure->getPrevious()?->getCode() ?? $failure->getCode();

            ($this->logger)(sprintf(
                'ClaimShield audit: security event %s not recorded (request %s, SQLSTATE %s).',
                $event->type()->value,
                $request->requestId(),
                preg_replace('/[^A-Z0-9]/', '', strtoupper((string) $code)) ?: 'unknown'
            ));
        }
    }
}
