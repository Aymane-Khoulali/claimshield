<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Config\Env;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class EnvTest extends TestCase
{
    public function testReturnsDefaultWhenVariableIsMissing(): void
    {
        $result = Env::get(
            'CLAIMSHIELD_TEST_MISSING_VARIABLE_12345',
            'fallback'
        );

        self::assertSame('fallback', $result);
    }

    public function testThrowsExceptionWhenRequiredVariableIsMissing(): void
    {
        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage(
            'Missing required environment variable'
        );

        Env::required('CLAIMSHIELD_TEST_MISSING_VARIABLE_12345');
    }

    public function testReadsEnvironmentVariable(): void
    {
        $_ENV['CLAIMSHIELD_TEST_VALUE'] = 'testing';

        try {
            self::assertSame(
                'testing',
                Env::get('CLAIMSHIELD_TEST_VALUE')
            );
        } finally {
            unset($_ENV['CLAIMSHIELD_TEST_VALUE']);
        }
    }
}
