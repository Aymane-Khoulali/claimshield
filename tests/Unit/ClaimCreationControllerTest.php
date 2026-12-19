<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Audit\AuditContextInterface;
use ClaimShield\Controllers\ClaimCreationController;
use ClaimShield\Middleware\RoleCheckerInterface;
use ClaimShield\Repositories\ClaimRepositoryInterface;
use ClaimShield\Repositories\PolicyRepositoryInterface;
use ClaimShield\Repositories\TransactionManagerInterface;
use ClaimShield\Repositories\UserRepositoryInterface;
use ClaimShield\Services\AuthenticationService;
use ClaimShield\Services\ClaimService;
use ClaimShield\Services\ClaimSubmissionPreparer;
use ClaimShield\Validation\ClaimInputValidator;
use PHPUnit\Framework\TestCase;

final class ClaimCreationControllerTest extends TestCase
{
    private function controller(int $status): ClaimCreationController
    {
        $roles = $this->createMock(RoleCheckerInterface::class);
        $roles->expects(self::once())
            ->method('check')
            ->with(['CUSTOMER'])
            ->willReturn($status);

        $claims = $this->createMock(ClaimRepositoryInterface::class);
        $claims->expects(self::never())->method('create');

        $service = new ClaimService(
            new ClaimSubmissionPreparer(new ClaimInputValidator()),
            $claims,
            $this->createStub(PolicyRepositoryInterface::class),
            $this->createStub(TransactionManagerInterface::class),
            $this->createStub(AuditContextInterface::class)
        );

        return new ClaimCreationController(
            $roles,
            new AuthenticationService(
                $this->createStub(UserRepositoryInterface::class)
            ),
            $service
        );
    }

    protected function tearDown(): void
    {
        http_response_code(200);
    }

    public function testAnonymousSubmissionIsRejected(): void
    {
        $controller = $this->controller(401);

        ob_start();
        try {
            $controller->submit([]);
            $output = ob_get_contents();
        } finally {
            ob_end_clean();
        }

        self::assertSame(401, http_response_code());
        self::assertSame('401 Unauthorized', $output);
    }

    public function testForbiddenRoleCannotSubmit(): void
    {
        $controller = $this->controller(403);

        ob_start();
        try {
            $controller->submit([]);
            $output = ob_get_contents();
        } finally {
            ob_end_clean();
        }

        self::assertSame(403, http_response_code());
        self::assertSame('403 Forbidden', $output);
    }

    public function testInvalidCsrfIsRejectedBeforeClaimCreation(): void
    {
        $controller = $this->controller(200);

        ob_start();
        try {
            $controller->submit([
                'csrf_token' => 'invalid',
                'policy_id' => '201',
            ]);
            $output = ob_get_contents();
        } finally {
            ob_end_clean();
        }

        self::assertSame(403, http_response_code());
        self::assertSame('Invalid CSRF token.', $output);
    }
}
