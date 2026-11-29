<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

/**
 * Request-scoped audit context on the shared business PDO connection.
 *
 * Lifecycle per HTTP request:
 *   beginRequest()            -> always first: clears any stale context
 *   bindAuthenticatedUser()   -> only with the array returned by AuthenticationService::currentUser()
 *   requireAttribution()      -> before every critical business write
 *   clear()                   -> logout, exceptions, request termination
 */
interface AuditContextInterface
{
    /**
     * Clears any context left on the connection and starts a new request scope.
     *
     * @throws AuditContextException if the context cannot be cleared
     */
    public function beginRequest(RequestContext $request): void;

    /**
     * Attributes subsequent audited changes to the validated user.
     *
     * @param array{id: int, role: string} $currentUser result of AuthenticationService::currentUser()
     * @throws AuditContextException if called before beginRequest() or with an invalid user
     */
    public function bindAuthenticatedUser(array $currentUser): void;

    /**
     * Guard for critical business writes: verifies on the database connection
     * that the bound user is still the active context.
     *
     * @return int the attributed user id
     * @throws AuditContextException if no valid attribution is in place
     */
    public function requireAttribution(): int;

    /** Idempotent. Never throws (used in cleanup paths). */
    public function clear(): void;

    public function boundUserId(): ?int;
}
