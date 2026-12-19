<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

/**
 * Immutable, sanitized description of the current HTTP request,
 * used to correlate audit rows and security events.
 *
 * Trust rules (V1):
 * - The client IP is REMOTE_ADDR only, validated; forwarded headers are ignored.
 * - The path never contains a query string or fragment (tokens often travel there).
 */
final class RequestContext
{
    private const MAX_PATH = 255;
    private const MAX_USER_AGENT = 255;
    private const ALLOWED_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];

    private function __construct(
        private readonly string $requestId,
        private readonly ?string $sourceIp,
        private readonly ?string $method,
        private readonly ?string $path,
        private readonly ?string $userAgent
    ) {
    }

    /** @param array<string, mixed> $server usually $_SERVER */
    public static function fromGlobals(array $server): self
    {
        return new self(
            self::newRequestId(),
            self::sanitizeIp($server['REMOTE_ADDR'] ?? null),
            self::sanitizeMethod($server['REQUEST_METHOD'] ?? null),
            self::sanitizePath($server['REQUEST_URI'] ?? null),
            self::sanitizeUserAgent($server['HTTP_USER_AGENT'] ?? null)
        );
    }

    /** For CLI scripts and tests: no network data. */
    public static function forCli(): self
    {
        return new self(self::newRequestId(), null, null, null, null);
    }

    public function requestId(): string
    {
        return $this->requestId;
    }

    public function sourceIp(): ?string
    {
        return $this->sourceIp;
    }

    public function method(): ?string
    {
        return $this->method;
    }

    public function path(): ?string
    {
        return $this->path;
    }

    public function userAgent(): ?string
    {
        return $this->userAgent;
    }

    private static function newRequestId(): string
    {
        return bin2hex(random_bytes(16));
    }

    private static function sanitizeIp(mixed $ip): ?string
    {
        if (!is_string($ip)) {
            return null;
        }

        $valid = filter_var($ip, FILTER_VALIDATE_IP);

        return is_string($valid) ? $valid : null;
    }

    private static function sanitizeMethod(mixed $method): ?string
    {
        if (!is_string($method)) {
            return null;
        }

        $method = strtoupper($method);

        return in_array($method, self::ALLOWED_METHODS, true) ? $method : null;
    }

    private static function sanitizePath(mixed $uri): ?string
    {
        if (!is_string($uri) || $uri === '') {
            return null;
        }

        $path = parse_url($uri, PHP_URL_PATH);

        if (!is_string($path) || $path === '' || $path[0] !== '/') {
            return null;
        }

        // Control characters are never needed in a logged path.
        $path = preg_replace('/[\x00-\x1F\x7F]/', '', $path) ?? '';

        return $path === '' ? null : substr($path, 0, self::MAX_PATH);
    }

    private static function sanitizeUserAgent(mixed $userAgent): ?string
    {
        if (!is_string($userAgent) || $userAgent === '') {
            return null;
        }

        $userAgent = preg_replace('/[\x00-\x1F\x7F]/', '', $userAgent) ?? '';

        return $userAgent === '' ? null : mb_substr($userAgent, 0, self::MAX_USER_AGENT);
    }
}
