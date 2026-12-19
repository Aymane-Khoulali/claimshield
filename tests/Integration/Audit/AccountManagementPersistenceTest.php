<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Integration\Audit;

use ClaimShield\Audit\MySqlAuditContext;
use ClaimShield\Audit\RequestContext;
use ClaimShield\Repositories\MySqlAccountRepository;
use ClaimShield\Repositories\MySqlTransactionManager;
use ClaimShield\Repositories\MySqlUserRepository;
use ClaimShield\Services\AccountManagementService;

final class AccountManagementPersistenceTest extends AuditIntegrationTestCase
{
    public function testStaffCreationAndRoleChangePersistWithAudit(): void
    {
        $audit = new MySqlAuditContext($this->app);
        $audit->beginRequest(RequestContext::forCli());
        $actor = ['id' => 41, 'role' => 'ADMIN'];
        $audit->bindAuthenticatedUser($actor);
        $service = new AccountManagementService(new MySqlAccountRepository($this->app), new MySqlTransactionManager($this->app), $audit);
        $users = new MySqlUserRepository($this->app);
        try {
            $email = 'workflow-' . bin2hex(random_bytes(8)) . '@example.invalid';
            $password = bin2hex(random_bytes(16));
            $id = $service->create($actor, ['email' => $email, 'password' => $password, 'role' => 'ADJUSTER']);
            $user = $users->findById($id);
            self::assertSame('ADJUSTER', $user['role']);
            self::assertTrue(password_verify($password, $user['password_hash']));
            self::assertSame(41, (int) $this->latestAudit('users', $id)['actor_user_id']);

            $service->update($actor, $id, ['role' => 'MANAGER', 'status' => 'disabled']);
            $updated = $users->findById($id);
            self::assertSame('MANAGER', $updated['role']);
            self::assertSame('disabled', $updated['status']);
            $roles = $this->app->prepare('SELECT COUNT(*) FROM user_roles WHERE user_id = ?');
            $roles->execute([$id]);
            self::assertSame(2, (int) $roles->fetchColumn());
            self::assertSame(41, (int) $this->latestAudit('users', $id)['actor_user_id']);
        } finally {
            $audit->clear();
        }
    }
}
