<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration\Audit;

use ClaimShield\Security\LoginThrottle;

final class LoginThrottlePersistenceTest extends AuditIntegrationTestCase
{
    public function testFiveReservationsAllowedThenBlockedAcrossConnections(): void
    {
        $identifier = 'throttle-' . bin2hex(random_bytes(8)) . '@example.invalid';
        $ip = '192.0.2.' . random_int(1, 254);
        $throttle = new LoginThrottle($this->app);
        for ($i = 0; $i < 5; $i++) {
            self::assertTrue($throttle->reserve($identifier, $ip));
        }
        $otherConnection = self::connect('claimshield_app', 'CLAIMSHIELD_IT_APP_PASSWORD');
        self::assertFalse((new LoginThrottle($otherConnection))->reserve($identifier, $ip));
        self::assertMySqlError(1142, fn () => $this->app->query('SELECT * FROM login_rate_limits'), 'Business account must not read throttle state.');
    }
}
