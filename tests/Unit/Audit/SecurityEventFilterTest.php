<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit\Audit;

use ClaimShield\Monitoring\SecurityEventFilter;
use DateTimeImmutable;
use DateTimeZone;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SecurityEventFilterTest extends TestCase
{
    public function testDefaultsToTheLastSevenDays(): void
    {
        $now = new DateTimeImmutable('2026-11-29 12:00:00', new DateTimeZone('UTC'));
        $filter = SecurityEventFilter::fromQuery([], $now);

        self::assertSame('2026-11-22 12:00:00', $filter->from->format('Y-m-d H:i:s'));
        self::assertSame(1, $filter->page);
        self::assertSame(25, $filter->limit);
    }

    public function testValidFiltersAreAccepted(): void
    {
        $filter = SecurityEventFilter::fromQuery([
            'from' => '2026-11-01', 'to' => '2026-11-29', 'severity' => 'HIGH',
            'category' => 'AUTHORIZATION', 'event_type' => 'ACCESS_DENIED', 'page' => '2', 'limit' => '50',
        ]);

        self::assertSame(['HIGH', 'AUTHORIZATION', 'ACCESS_DENIED', 50], [$filter->severity, $filter->category, $filter->eventType, $filter->offset()]);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function invalidQueries(): iterable
    {
        yield 'sql in severity' => [['severity' => "HIGH' OR '1'='1"]];
        yield 'lowercase severity' => [['severity' => 'high']];
        yield 'unknown event type' => [['event_type' => 'DROP_TABLE']];
        yield 'bad date' => [['from' => '2026-02-30']];
        yield 'date with time' => [['from' => '2026-11-01 00:00']];
        yield 'reversed period' => [['from' => '2026-11-29', 'to' => '2026-11-01']];
        yield 'period too long' => [['from' => '2026-01-01', 'to' => '2026-11-29']];
        yield 'limit too big' => [['limit' => '1000']];
        yield 'negative page' => [['page' => '-1']];
        yield 'array injection' => [['severity' => ['HIGH']]];
    }

    #[DataProvider('invalidQueries')]
    public function testInvalidFiltersAreRejected(array $query): void
    {
        $this->expectException(InvalidArgumentException::class);
        SecurityEventFilter::fromQuery($query);
    }
}
