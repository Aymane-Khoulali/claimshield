<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Controllers\ClaimSubmissionController;
use ClaimShield\Middleware\RoleCheckerInterface;
use PHPUnit\Framework\TestCase;

final class ClaimSubmissionControllerTest extends TestCase
{
    private function controllerFor(int $status): ClaimSubmissionController
    {
        $roles = $this->createMock(RoleCheckerInterface::class);

        $roles->expects(self::once())
            ->method('check')
            ->with(['CUSTOMER'])
            ->willReturn($status);

        return new ClaimSubmissionController($roles);
    }

    public function testCustomerCanSeeSubmissionForm(): void
    {
        $controller = $this->controllerFor(200);

        ob_start();

        try {
            $controller->show();
            $html = ob_get_contents();
        } finally {
            ob_end_clean();
        }

        self::assertIsString($html);
        self::assertStringContainsString(
            'Submit an insurance claim',
            $html
        );
        self::assertStringContainsString(
            'action="/claims"',
            $html
        );
        self::assertStringContainsString(
            'name="csrf_token"',
            $html
        );
        self::assertStringContainsString(
            'name="policy_id"',
            $html
        );
        self::assertStringContainsString(
            'type="submit" disabled',
            $html
        );
    }

    public function testAnonymousUserCannotSeeSubmissionForm(): void
    {
        $controller = $this->controllerFor(401);

        ob_start();

        try {
            $controller->show();
            $output = ob_get_contents();
        } finally {
            ob_end_clean();
        }

        self::assertSame('401 Unauthorized', $output);
        self::assertStringNotContainsString(
            '<form',
            (string) $output
        );
    }

    public function testForbiddenRoleCannotSeeSubmissionForm(): void
    {
        $controller = $this->controllerFor(403);

        ob_start();

        try {
            $controller->show();
            $output = ob_get_contents();
        } finally {
            ob_end_clean();
        }

        self::assertSame('403 Forbidden', $output);
        self::assertStringNotContainsString(
            '<form',
            (string) $output
        );
    }
}
