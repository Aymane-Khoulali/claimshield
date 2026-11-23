<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\SessionManager;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use PHPUnit\Framework\TestCase;

final class CsrfTokenTest extends TestCase
{
    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testGenerateCreatesValidToken(): void
    {
        $token = CsrfToken::generate();

        self::assertMatchesRegularExpression(
            '/\A[a-f0-9]{64}\z/D',
            $token
        );

        self::assertTrue(CsrfToken::validate($token));

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testGenerateReusesExistingToken(): void
    {
        $first = CsrfToken::generate();
        $second = CsrfToken::generate();

        self::assertSame($first, $second);

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testMissingAndInvalidTokensAreRejected(): void
    {
        CsrfToken::generate();

        self::assertFalse(CsrfToken::validate(null));
        self::assertFalse(CsrfToken::validate(''));
        self::assertFalse(CsrfToken::validate('invalid'));
        self::assertFalse(CsrfToken::validate(str_repeat('a', 63)));
        self::assertFalse(CsrfToken::validate(str_repeat('A', 64)));
        self::assertFalse(CsrfToken::validate(['token']));

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testDifferentWellFormedTokenIsRejected(): void
    {
        $token = CsrfToken::generate();

        $different = $token[0] === 'a'
            ? 'b' . substr($token, 1)
            : 'a' . substr($token, 1);

        self::assertFalse(CsrfToken::validate($different));

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testRotationInvalidatesPreviousToken(): void
    {
        $old = CsrfToken::generate();
        $new = CsrfToken::rotate();

        self::assertNotSame($old, $new);
        self::assertFalse(CsrfToken::validate($old));
        self::assertTrue(CsrfToken::validate($new));

        SessionManager::destroy();
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testValidationFailsAfterSessionDestruction(): void
    {
        $token = CsrfToken::generate();

        SessionManager::destroy();

        self::assertFalse(CsrfToken::validate($token));
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testCorruptedSessionTokenIsReplaced(): void
    {
        CsrfToken::generate();

        $_SESSION['csrf_token'] = 'corrupted';

        $replacement = CsrfToken::generate();

        self::assertMatchesRegularExpression(
            '/\A[a-f0-9]{64}\z/D',
            $replacement
        );

        self::assertSame(
            $replacement,
            $_SESSION['csrf_token']
        );

        SessionManager::destroy();
    }
}
