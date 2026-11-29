<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

use LogicException;
use PDO;
use PDOException;

/**
 * Strict recorder: calls sp_record_security_event on the business PDO and throws on failure.
 *
 * It refuses to run inside an open transaction: an event written inside a transaction
 * that is later rolled back would be lost (proven by SQL test D03). Denied actions must
 * therefore be recorded AFTER rollBack().
 */
final class MySqlSecurityEventRecorder implements SecurityEventRecorderInterface
{
    public function __construct(
        private readonly PDO $businessPdo
    ) {
    }

    public function record(SecurityEvent $event, RequestContext $request): void
    {
        if ($this->businessPdo->inTransaction()) {
            throw new LogicException('Security events must be recorded outside business transactions: roll back first.');
        }

        $details = $event->details() === []
            ? null
            : json_encode($event->details(), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);

        $parameters = [
            $event->type()->value,
            $event->userId(),
            null,                               // target user: account-admin events are produced by triggers
            $event->attemptedIdentifier(),      // hashed by the procedure
            $event->resourceType(),
            $event->resourceId(),
            $event->reasonCode(),
            $event->httpStatus(),
            $request->method(),
            $request->path(),
            $request->sourceIp(),
            $request->userAgent(),
            $request->requestId(),
            $details,
        ];

        try {
            $statement = $this->businessPdo->prepare(
                'CALL sp_record_security_event(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
            );

            foreach ($parameters as $index => $value) {
                $statement->bindValue(
                    $index + 1,
                    $value,
                    match (true) {
                        $value === null => PDO::PARAM_NULL,
                        is_int($value) => PDO::PARAM_INT,
                        default => PDO::PARAM_STR,
                    }
                );
            }

            $statement->execute();
            $statement->closeCursor();
        } catch (PDOException $exception) {
            // Only the event type and SQLSTATE are exposed: never the identifier or details.
            throw new SecurityEventRecordingException(
                sprintf('Security event %s could not be recorded (SQLSTATE %s).', $event->type()->value, (string) $exception->getCode()),
                0,
                $exception
            );
        }
    }
}
