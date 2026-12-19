<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Audit\AuditRequestScope;
use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Repositories\MySqlAccountRepository;
use ClaimShield\Security\ApplicationRole;
use ClaimShield\Security\ClaimAccessDenied;
use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\AccountManagementService;
use ClaimShield\Views\Portal;

final class AccountManagementController
{
    public function __construct(
        private readonly AuditRequestScope $scope,
        private readonly MySqlAccountRepository $accounts,
        private readonly AccountManagementService $service
    ) {}

    public function index(array $query): void
    {
        $status = $this->scope->roleChecker('user')->check(['ADMIN']);
        if ($status !== 200) {
            Portal::error($status, 'Access denied.');
            return;
        }
        $actor = $this->scope->authentication()->currentUser();
        $offset = max(0, min(1000000, filter_var($query['offset'] ?? 0, FILTER_VALIDATE_INT) ?: 0));
        $accounts = $this->accounts->listAccounts(null, 25, $offset);
        Portal::start('User administration', $actor, '/admin/users', 'Manage staff identities, authorized roles and account status.');
        echo '<section><h2>Create staff account</h2><form method="post" action="/admin/users/create">' . Portal::csrf()
            . '<div class="form-grid"><label>Email <input name="email" type="email" maxlength="254" required></label>'
            . '<label>Temporary password <input name="password" type="password" minlength="12" maxlength="72" autocomplete="new-password" required></label>'
            . '<label>Role <select name="role"><option>ADJUSTER</option><option>MANAGER</option><option>ADMIN</option></select></label>'
            . '</div><button>Create account</button></form></section>';
        echo '<div class="table-card"><div class="panel-head"><h2>Account directory</h2><span class="muted">' . count($accounts) . ' on this page</span></div><div class="scroll"><table><thead><tr><th>Account</th><th>Role</th><th>Status</th><th>Manage access</th></tr></thead><tbody>';
        foreach ($accounts as $account) {
            $id = (int) $account['id'];
            echo '<tr class="account-row"><td>' . Portal::escape($account['email']) . '<span class="cell-sub">Account ID ' . $id . '</span></td><td>' . Portal::badge($account['role']) . '</td><td>' . Portal::badge($account['status']) . '</td><td>';
            if ($id === $actor['id']) {
                echo 'Current administrator';
            } else {
                echo '<form method="post" action="/admin/users">' . Portal::csrf() . '<input type="hidden" name="id" value="' . $id . '">'
                    . '<label>Role<select name="role">';
                foreach (ApplicationRole::cases() as $role) {
                    echo '<option' . ($role->value === $account['role'] ? ' selected' : '') . '>' . $role->value . '</option>';
                }
                echo '</select></label><label>Status<select name="status">';
                foreach (['pending', 'active', 'locked', 'disabled'] as $status) {
                    echo '<option' . ($status === $account['status'] ? ' selected' : '') . '>' . $status . '</option>';
                }
                echo '</select></label><button>Save</button></form>';
            }
            echo '</td></tr>';
        }
        echo '</tbody></table></div></div>';
        Portal::pagination('/admin/users', $offset, count($accounts), 25);
        Portal::end();
    }

    public function create(array $input): void
    {
        $status = $this->scope->roleChecker('user')->check(['ADMIN']);
        if ($status !== 200) {
            Portal::error($status, 'Access denied.');
            return;
        }
        $actor = $this->scope->authentication()->currentUser();
        if (!CsrfToken::validate($input['csrf_token'] ?? null)) {
            $this->scope->events()->record(SecurityEvent::csrfFailure($actor['id']), $this->scope->request());
            Portal::error(403, 'Invalid CSRF token.');
            return;
        }
        try {
            $this->service->create($actor, $input);
        } catch (ClaimAccessDenied) {
            Portal::error(403, 'Access denied.');
            return;
        } catch (\DomainException) {
            Portal::error(422, 'Invalid account data.');
            return;
        } catch (\Throwable $error) {
            error_log('Account creation error: ' . get_class($error));
            Portal::error(409, 'Unable to create account. Check that the email is available.');
            return;
        }
        CsrfToken::rotate();
        header('Location: /admin/users', true, 303);
    }

    public function update(array $input): void
    {
        $status = $this->scope->roleChecker('user')->check(['ADMIN']);
        if ($status !== 200) {
            Portal::error($status, 'Access denied.');
            return;
        }
        $actor = $this->scope->authentication()->currentUser();
        if (!CsrfToken::validate($input['csrf_token'] ?? null)) {
            $this->scope->events()->record(SecurityEvent::csrfFailure($actor['id']), $this->scope->request());
            Portal::error(403, 'Invalid CSRF token.');
            return;
        }
        $id = filter_var($input['id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        if (!$id) {
            Portal::error(400, 'Invalid account.');
            return;
        }
        try {
            $this->service->update($actor, $id, $input);
        } catch (ClaimAccessDenied) {
            $this->scope->events()->record(SecurityEvent::accessDenied($actor['id'], 'user', $id, 'RESOURCE_NOT_PERMITTED'), $this->scope->request());
            Portal::error(403, 'Access denied.');
            return;
        } catch (\DomainException) {
            Portal::error(409, 'Account change rejected. Check the account and open assignments.');
            return;
        } catch (\Throwable $error) {
            error_log('Account management error: ' . get_class($error));
            Portal::error(500, 'Unable to save account change.');
            return;
        }
        CsrfToken::rotate();
        header('Location: /admin/users', true, 303);
    }
}
