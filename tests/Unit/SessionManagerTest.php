<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Services\SessionManager;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class SessionManagerTest extends TestCase
{
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testSessionStartsWithSecureConfiguration(): void
    {
        $_SERVER['HTTPS'] = 'off';

        SessionManager::start();

        self::assertSame(PHP_SESSION_ACTIVE, session_status());
        self::assertSame('CLAIMSHIELDSESSID', session_name());
        self::assertSame('1', ini_get('session.use_strict_mode'));
        self::assertSame('1', ini_get('session.use_only_cookies'));
        self::assertSame('0', ini_get('session.use_trans_sid'));

        $params = session_get_cookie_params();

        self::assertTrue($params['httponly']);
        self::assertSame('Lax', $params['samesite']);
        self::assertSame('/', $params['path']);
        self::assertFalse($params['secure']);
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testStartingAnActiveSessionIsSafe(): void
    {
        SessionManager::start();

        $originalId = session_id();

        SessionManager::start();

        self::assertSame($originalId, session_id());
        self::assertSame(PHP_SESSION_ACTIVE, session_status());
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testHttpsRequiresSecureCookie(): void
    {
        $_SERVER['HTTPS'] = 'on';

        SessionManager::start();

        $params = session_get_cookie_params();

        self::assertTrue($params['secure']);
        self::assertTrue($params['httponly']);
        self::assertSame('Lax', $params['samesite']);
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testRegenerationChangesSessionIdAndPreservesData(): void
    {
        SessionManager::start();

        $_SESSION['user_id'] = 42;
        $originalId = session_id();

        SessionManager::regenerate();

        self::assertNotSame($originalId, session_id());
        self::assertSame(42, $_SESSION['user_id']);
        self::assertSame(PHP_SESSION_ACTIVE, session_status());
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testDestroyClearsSessionAndDeactivatesIt(): void
    {
        SessionManager::start();

        $_SESSION['user_id'] = 42;
        SessionManager::destroy();

        self::assertSame([], $_SESSION);
        self::assertSame(PHP_SESSION_NONE, session_status());
    }

}
