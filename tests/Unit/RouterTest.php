<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Http\Router;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class RouterTest extends TestCase
{
    protected function setUp(): void
    {
        http_response_code(200);
    }

    public function testGetRouteDispatches(): void
    {
        $router = new Router();

        $router->get('/hello', static function (): void {
            echo 'Hello ClaimShield';
        });

        ob_start();
        $router->dispatch('GET', '/hello');
        $output = ob_get_clean();

        self::assertSame('Hello ClaimShield', $output);
        self::assertSame(200, http_response_code());
    }

    public function testPostRouteDispatches(): void
    {
        $router = new Router();

        $router->post('/login', static function (): void {
            echo 'Login submitted';
        });

        ob_start();
        $router->dispatch('POST', '/login');
        $output = ob_get_clean();

        self::assertSame('Login submitted', $output);
        self::assertSame(200, http_response_code());
    }

    public function testQueryStringDoesNotChangeRouteMatching(): void
    {
        $router = new Router();

        $router->get('/dashboard', static function (): void {
            echo 'Dashboard';
        });

        ob_start();
        $router->dispatch('GET', '/dashboard?page=2');
        $output = ob_get_clean();

        self::assertSame('Dashboard', $output);
    }

    public function testUnknownRouteReturns404(): void
    {
        $router = new Router();

        ob_start();
        $router->dispatch('GET', '/unknown');
        $output = ob_get_clean();

        self::assertSame(404, http_response_code());
        self::assertSame('404 Not Found', $output);
    }

    public function testUnsupportedMethodOnKnownRouteReturns405(): void
    {
        $router = new Router();

        $router->get('/login', static function (): void {
            echo 'Login page';
        });

        ob_start();
        $router->dispatch('POST', '/login');
        $output = ob_get_clean();

        self::assertSame(405, http_response_code());
        self::assertSame('405 Method Not Allowed', $output);
    }

    public function testInvalidRequestUriReturns400(): void
    {
        $router = new Router();

        ob_start();
        $router->dispatch('GET', '');
        $output = ob_get_clean();

        self::assertSame(400, http_response_code());
        self::assertSame('400 Bad Request', $output);
    }

    public function testDuplicateRouteRegistrationIsRejected(): void
    {
        $router = new Router();

        $router->get('/login', static function (): void {
        });

        $this->expectException(InvalidArgumentException::class);

        $router->get('/login', static function (): void {
        });
    }

    public function testUnsupportedRouteRegistrationIsRejected(): void
    {
        $router = new Router();

        $this->expectException(InvalidArgumentException::class);

        $router->add('DELETE', '/claims', static function (): void {
        });
    }

    public function testRelativeRoutePathIsRejected(): void
    {
        $router = new Router();

        $this->expectException(InvalidArgumentException::class);

        $router->get('login', static function (): void {
        });
    }
}
