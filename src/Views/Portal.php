<?php

declare(strict_types=1);

namespace ClaimShield\Views;

use ClaimShield\Security\CsrfToken;

final class Portal
{
    private static bool $appLayout = false;

    public static function escape(mixed $value): string
    {
        return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function head(string $title): void
    {
        header('Content-Type: text/html; charset=UTF-8');
        $title = self::escape($title);
        echo '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            . '<title>' . $title . ' | ClaimShield</title><link rel="stylesheet" href="/assets/css/claimshield.css"></head>';
    }

    public static function brand(string $href = '/'): string
    {
        return '<a class="brand" href="' . self::escape($href) . '"><span class="brand-mark" aria-hidden="true"><span></span></span><span>Claim<span class="brand-accent">Shield</span></span></a>';
    }

    public static function start(string $title, ?array $actor = null, string $active = '', string $subtitle = ''): void
    {
        self::$appLayout = $actor !== null;
        self::head($title);
        $heading = self::escape($title);
        if ($actor === null) {
            echo '<body class="public-page"><header class="public-nav">' . self::brand() . '<a class="button secondary" href="/dashboard">Dashboard</a></header>'
                . '<main class="standalone"><h1>' . $heading . '</h1>';
            return;
        }

        $role = (string) $actor['role'];
        $id = (int) $actor['id'];
        $navigation = ['/dashboard' => ['Overview', 'overview']];
        $navigation += match ($role) {
            'CUSTOMER' => ['/policies' => ['My policies', 'policy'], '/claims' => ['My claims', 'claims'], '/claims/new' => ['Submit claim', 'add']],
            'ADJUSTER' => ['/claims' => ['Assigned claims', 'claims']],
            'MANAGER' => ['/claims' => ['Claims workspace', 'claims']],
            'ADMIN' => ['/admin/users' => ['User administration', 'users'], '/admin/security-monitor' => ['Security events', 'activity']],
            default => [],
        };
        echo '<body class="app"><a class="skip-link" href="#main">Skip to content</a><aside class="sidebar">'
            . self::brand('/dashboard') . '<div class="nav-caption">WORKSPACE</div><nav aria-label="Main navigation">';
        foreach ($navigation as $url => [$label, $icon]) {
            echo '<a href="' . $url . '" class="nav-link' . ($active === $url ? ' selected' : '') . '"'
                . ($active === $url ? ' aria-current="page"' : '') . '><span class="nav-icon icon-' . $icon . '" aria-hidden="true"></span>'
                . self::escape($label) . '</a>';
        }
        echo '</nav><div class="sidebar-bottom"><div class="workspace-identity"><span class="avatar">' . self::escape(substr($role, 0, 1))
            . '</span><div><strong>' . self::escape(ucfirst(strtolower($role))) . '</strong><small>Account ID: ' . $id
            . '</small></div></div><form method="post" action="/logout">' . self::csrf()
            . '<button class="signout" type="submit">Sign out <span aria-hidden="true">↗</span></button></form></div></aside>'
            . '<div class="app-main"><header class="topbar"><span>ClaimShield <span class="crumb">/</span> Workspace</span><span class="session-label"><i></i>'
            . self::escape($role) . '</span></header><main id="main" class="content"><div class="page-heading"><h1>' . $heading . '</h1>';
        if ($subtitle !== '') {
            echo '<p>' . self::escape($subtitle) . '</p>';
        }
        echo '</div>';
    }

    public static function end(): void
    {
        echo '</main>' . (self::$appLayout ? '</div>' : '') . '</body></html>';
        self::$appLayout = false;
    }

    public static function csrf(): string
    {
        return '<input type="hidden" name="csrf_token" value="' . self::escape(CsrfToken::generate()) . '">';
    }

    public static function badge(mixed $value): string
    {
        $value = (string) $value;
        $tone = match (strtoupper($value)) {
            'APPROVED', 'ACTIVE', 'SUCCESS', 'INFO' => 'green',
            'REJECTED', 'DISABLED', 'LOCKED', 'CRITICAL', 'FAILURE', 'DENIED' => 'red',
            'UNDER_REVIEW', 'WARNING', 'PENDING', 'HIGH' => 'amber',
            'RECOMMENDED', 'SUBMITTED' => 'blue',
            default => 'neutral',
        };
        return '<span class="badge badge-' . $tone . '">' . self::escape(str_replace('_', ' ', $value)) . '</span>';
    }

    public static function error(int $status, string $message): void
    {
        http_response_code($status);
        self::start('Request unavailable');
        echo '<div class="error-screen"><span class="error-code">' . $status . '</span><h2>' . self::escape($message)
            . '</h2><a class="button" href="/dashboard">Return to dashboard</a><a class="button secondary" href="/login">Sign in</a></div>';
        self::end();
    }

    public static function pagination(string $path, int $offset, int $count, int $size): void
    {
        echo '<nav class="pagination" aria-label="Pagination"><span>Page ' . (intdiv($offset, $size) + 1) . '</span>';
        if ($offset > 0) {
            echo '<a class="button secondary" href="' . self::escape($path) . '?offset=' . max(0, $offset - $size) . '">Previous</a> ';
        }
        if ($count === $size) {
            echo '<a class="button secondary" href="' . self::escape($path) . '?offset=' . ($offset + $size) . '">Next</a>';
        }
        echo '</nav>';
    }
}
