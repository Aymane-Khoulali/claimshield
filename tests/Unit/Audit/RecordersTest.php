<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit\Audit;

use ClaimShield\Audit\FailOpenSecurityEventRecorder;
use ClaimShield\Audit\MySqlSecurityEventRecorder;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Audit\SecurityEventRecordingException;
use ClaimShield\Tests\Fixtures\Audit\SpySecurityEventRecorder;
use LogicException;
use PDO;
use PHPUnit\Framework\TestCase;

final class RecordersTest extends TestCase
{
    public function testRecorderRefusesToWriteInsideATransaction(): void
    {
        $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
        $pdo->beginTransaction();

        $this->expectException(LogicException::class);
        (new MySqlSecurityEventRecorder($pdo))->record(SecurityEvent::logout(11), RequestContext::forCli());
    }

    public function testStrictRecorderFailureNeverExposesTheIdentifier(): void
    {
        // SQLite has no stored procedures: the call fails like an unavailable audit layer.
        $pdo = new PDO('sqlite::memory:', null, null, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);

        try {
            (new MySqlSecurityEventRecorder($pdo))->record(
                SecurityEvent::loginFailure('alice.customer@example.invalid'),
                RequestContext::forCli()
            );
            self::fail('Expected a recording exception.');
        } catch (SecurityEventRecordingException $exception) {
            self::assertStringContainsString('LOGIN_FAILURE', $exception->getMessage());
            self::assertStringNotContainsString('alice', $exception->getMessage());
        }
    }

    public function testFailOpenRecorderContinuesWithASanitizedLogLine(): void
    {
        $lines = [];
        $inner = new SpySecurityEventRecorder(new SecurityEventRecordingException('db down', 0, new \PDOException('boom', 2002)));
        $recorder = new FailOpenSecurityEventRecorder($inner, static function (string $line) use (&$lines): void {
            $lines[] = $line;
        });
        $request = RequestContext::fromGlobals(['REQUEST_URI' => '/login?password=hunter2']);

        $recorder->record(SecurityEvent::loginFailure('alice.customer@example.invalid'), $request);

        self::assertCount(1, $lines);
        self::assertStringContainsString('LOGIN_FAILURE', $lines[0]);
        self::assertStringContainsString($request->requestId(), $lines[0]);
        foreach (['alice', 'example.invalid', 'hunter2', 'password'] as $secret) {
            self::assertStringNotContainsString($secret, $lines[0]);
        }
    }

    public function testFailOpenRecorderDoesNotHideProgrammingErrors(): void
    {
        $recorder = new FailOpenSecurityEventRecorder(new SpySecurityEventRecorder(new LogicException('inside transaction')), static fn () => null);

        $this->expectException(LogicException::class);
        $recorder->record(SecurityEvent::logout(11), RequestContext::forCli());
    }
}
