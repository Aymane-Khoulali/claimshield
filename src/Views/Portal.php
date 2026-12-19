<?php

declare(strict_types=1);

namespace ClaimShield\Views;

use ClaimShield\Security\CsrfToken;

final class Portal
{
    public static function escape(mixed $value): string
    {
        return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function start(string $title): void
    {
        header('Content-Type: text/html; charset=UTF-8');
        $title = self::escape($title);
        echo <<<HTML
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{$title} | ClaimShield</title><style>
body{font:16px system-ui,sans-serif;background:#f4f6fa;color:#172033;margin:0}
header{background:#172033;color:white;padding:1rem 5%;display:flex;justify-content:space-between}
header a{color:white} main{max-width:1050px;margin:2rem auto;padding:1.5rem;background:white;border-radius:12px}
table{border-collapse:collapse;width:100%;margin:1rem 0}th,td{padding:.7rem;text-align:left;border-bottom:1px solid #e2e8f0}
label{display:block;margin:.7rem 0} input,textarea,select,button{font:inherit;padding:.5rem;border:1px solid #94a3b8;border-radius:5px}
button{background:#172033;color:white;cursor:pointer} textarea{width:95%;min-height:100px} a{color:#1d4ed8}
section{padding:1rem 0;border-top:1px solid #e2e8f0} .scroll{overflow-x:auto} p{overflow-wrap:anywhere}
</style></head><body><header><strong>ClaimShield</strong><a href="/dashboard">Dashboard</a></header><main><h1>{$title}</h1>
HTML;
    }

    public static function end(): void
    {
        echo '</main></body></html>';
    }

    public static function csrf(): string
    {
        return '<input type="hidden" name="csrf_token" value="' . self::escape(CsrfToken::generate()) . '">';
    }

    public static function error(int $status, string $message): void
    {
        http_response_code($status);
        self::start('Request unavailable');
        echo '<p>' . self::escape($message) . '</p>';
        self::end();
    }

    public static function pagination(string $path, int $offset, int $count, int $size): void
    {
        if ($offset > 0) {
            echo '<a href="' . $path . '?offset=' . max(0, $offset - $size) . '">Previous</a> ';
        }
        if ($count === $size) {
            echo '<a href="' . $path . '?offset=' . ($offset + $size) . '">Next</a>';
        }
    }
}
