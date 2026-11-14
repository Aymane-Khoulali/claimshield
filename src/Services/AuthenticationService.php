<?php

declare(strict_types=1);

namespace ClaimShield\Services;

use ClaimShield\Repositories\UserRepositoryInterface;
use RuntimeException;

final class AuthenticationService
{
    private const ALLOWED_ROLES = [
        'CUSTOMER',
        'ADJUSTER',
        'MANAGER',
        'ADMIN',
    ];

    public function __construct(
        private readonly UserRepositoryInterface $users
    ) {
    }

    public function login(string $email, string $password): bool
    {
        // A new login attempt must never retain an earlier identity.
        if (session_status() === PHP_SESSION_ACTIVE) {
            unset(
                $_SESSION['user_id'],
                $_SESSION['user_role'],
                $_SESSION['user_email']
            );
        }

        $email = strtolower(trim($email));

        if ($email === '' || $password === '') {
            return false;
        }

        $user = $this->users->findByEmail($email);

        if ($user === null) {
            return false;
        }

        if (
            strtoupper($user['status']) !== 'ACTIVE'
            || !in_array(strtoupper($user['role']), self::ALLOWED_ROLES, true)
            || !password_verify($password, $user['password_hash'])
        ) {
            return false;
        }

        SessionManager::start();
        SessionManager::regenerate();

        $_SESSION['user_id'] = $user['id'];
        $_SESSION['user_role'] = strtoupper($user['role']);
        $_SESSION['user_email'] = $user['email'];

        return true;
    }

    public function logout(): void
    {
        SessionManager::destroy();
    }

    public function currentUser(): ?array
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            return null;
        }

        if (
            !isset($_SESSION['user_id'], $_SESSION['user_role'])
            || !is_int($_SESSION['user_id'])
            || !is_string($_SESSION['user_role'])
        ) {
            return null;
        }

        return [
            'id' => $_SESSION['user_id'],
            'role' => $_SESSION['user_role'],
        ];
    }
}
