<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit\Audit;

use ClaimShield\Audit\RequestContext;
use PHPUnit\Framework\TestCase;

final class RequestContextTest extends TestCase
{
    public function testQueryStringAndFragmentAreNeverKept(): void
    {
        $request = RequestContext::fromGlobals([
            'REQUEST_URI' => '/claims/303?token=abc123&password=x#top',
            'REQUEST_METHOD' => 'get',
            'REMOTE_ADDR' => '10.10.0.21',
        ]);

        self::assertSame('/claims/303', $request->path());
        self::assertSame('GET', $request->method());
        self::assertSame('10.10.0.21', $request->sourceIp());
    }

    public function testOnlyValidatedRemoteAddrIsTrusted(): void
    {
        $request = RequestContext::fromGlobals([
            'REMOTE_ADDR' => 'not-an-ip',
            'HTTP_X_FORWARDED_FOR' => '203.0.113.7',
        ]);

        self::assertNull($request->sourceIp());

        $ipv6 = RequestContext::fromGlobals(['REMOTE_ADDR' => '2001:db8::1']);
        self::assertSame('2001:db8::1', $ipv6->sourceIp());
    }

    public function testUnknownMethodsAndMalformedPathsAreDropped(): void
    {
        $request = RequestContext::fromGlobals([
            'REQUEST_METHOD' => 'TRACE',
            'REQUEST_URI' => 'http:///%%%',
        ]);

        self::assertNull($request->method());
        self::assertNull($request->path());
    }

    public function testUserAgentIsCappedAndStrippedOfControlCharacters(): void
    {
        $request = RequestContext::fromGlobals(['HTTP_USER_AGENT' => "evil\r\nInjected: header " . str_repeat('a', 400)]);

        self::assertStringNotContainsString("\n", (string) $request->userAgent());
        self::assertSame(255, mb_strlen((string) $request->userAgent()));
    }

    public function testEachRequestGetsAFreshRandomId(): void
    {
        $first = RequestContext::fromGlobals([]);
        $second = RequestContext::fromGlobals([]);

        self::assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $first->requestId());
        self::assertNotSame($first->requestId(), $second->requestId());
    }
}
