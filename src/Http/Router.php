<?php

declare(strict_types=1);

namespace ClaimShield\Http;

use Closure;
use InvalidArgumentException;

final class Router
{
    /** @var array<string, array<string, Closure>> */
    private array $routes = [];

    public function get(string $path, callable $handler): void
    {
        $this->add('GET', $path, $handler);
    }

    public function post(string $path, callable $handler): void
    {
        $this->add('POST', $path, $handler);
    }

    public function add(string $method, string $path, callable $handler): void
    {
        $method = strtoupper($method);

        if (!in_array($method, ['GET', 'POST'], true)) {
            throw new InvalidArgumentException('Unsupported route method.');
        }

        if ($path === '' || $path[0] !== '/') {
            throw new InvalidArgumentException(
                'Route path must begin with /.'
            );
        }

        if (isset($this->routes[$path][$method])) {
            throw new InvalidArgumentException(
                'Duplicate route registration.'
            );
        }

        $this->routes[$path][$method] = Closure::fromCallable($handler);
    }

    public function dispatch(string $method, string $uri): void
    {
        $method = strtoupper($method);

        $path = parse_url($uri, PHP_URL_PATH);

        if (!is_string($path) || $path === '') {
            http_response_code(400);
            header('Content-Type: text/plain; charset=UTF-8');
            echo '400 Bad Request';
            return;
        }

        if (!isset($this->routes[$path])) {
            http_response_code(404);
            header('Content-Type: text/plain; charset=UTF-8');
            echo '404 Not Found';
            return;
        }

        $allowedMethods = array_keys($this->routes[$path]);

        if (!isset($this->routes[$path][$method])) {
            http_response_code(405);
            header('Allow: ' . implode(', ', $allowedMethods));
            header('Content-Type: text/plain; charset=UTF-8');
            echo '405 Method Not Allowed';
            return;
        }

        ($this->routes[$path][$method])();
    }
}
