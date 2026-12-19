<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit\Audit;

use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Audit\SecurityEventType;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SecurityEventTest extends TestCase
{
    public function testLoginFailureUsesTheGenericV1Reason(): void
    {
        $event = SecurityEvent::loginFailure('alice.customer@example.invalid');

        self::assertSame(SecurityEventType::LOGIN_FAILURE, $event->type());
        self::assertSame('AUTH_FAILED', $event->reasonCode());
        self::assertNull($event->userId());
    }

    public function testAccessDeniedCarriesResourceAndReason(): void
    {
        $event = SecurityEvent::accessDenied(21, 'claim', 303, 'NOT_ASSIGNED');

        self::assertSame(['ACCESS_DENIED', 21, 'claim', 303, 'NOT_ASSIGNED', 403], [
            $event->type()->value, $event->userId(), $event->resourceType(),
            $event->resourceId(), $event->reasonCode(), $event->httpStatus(),
        ]);
    }

    public function testDatabaseOnlyEventsCannotBeBuilt(): void
    {
        $values = array_map(static fn (SecurityEventType $type): string => $type->value, SecurityEventType::cases());

        foreach (['ROLE_ASSIGNED', 'PASSWORD_CHANGED', 'DATA_CHANGE_WITHOUT_APP_CONTEXT', 'ACCOUNT_LOCKED'] as $forbidden) {
            self::assertNotContains($forbidden, $values);
        }
    }

    public function testBlockedLoginEventUsesGenericReason(): void
    {
        $event = SecurityEvent::loginBlocked('unknown@example.invalid');
        self::assertSame('LOGIN_BLOCKED', $event->type()->value);
        self::assertSame('RATE_LIMITED', $event->reasonCode());
        self::assertSame(429, $event->httpStatus());
        self::assertNull($event->userId());
    }

    public function testUnknownResourceTypeIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        SecurityEvent::accessDenied(21, 'claims', 303, 'NOT_ASSIGNED');
    }

    public function testReasonCodesMustBeUpperSnakeCase(): void
    {
        $this->expectException(InvalidArgumentException::class);
        SecurityEvent::accessDenied(21, 'claim', 303, 'not assigned; DROP TABLE');
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function forbiddenDetails(): iterable
    {
        yield 'password key' => [['password' => 'x']];
        yield 'csrf key' => [['csrf_token' => 'x']];
        yield 'session key' => [['session_id' => 'x']];
        yield 'email key' => [['email' => 'a@b.c']];
        yield 'nested value' => [['attempt' => ['x']]];
        yield 'non snake key' => [['Bad-Key' => 1]];
        yield 'long value' => [['note' => str_repeat('x', 101)]];
    }

    #[DataProvider('forbiddenDetails')]
    public function testSensitiveOrMalformedDetailsAreRefused(array $details): void
    {
        $this->expectException(InvalidArgumentException::class);
        SecurityEvent::accessDenied(21, 'claim', 303, 'NOT_ASSIGNED')->withDetails($details);
    }

    public function testSafeDetailsAreKept(): void
    {
        $event = SecurityEvent::invalidWorkflowAction(21, 301, 'ROLE_CANNOT_DECIDE')->withDetails(['attempted_action' => 'approve']);

        self::assertSame(['attempted_action' => 'approve'], $event->details());
        self::assertSame(409, $event->httpStatus());
    }
}
