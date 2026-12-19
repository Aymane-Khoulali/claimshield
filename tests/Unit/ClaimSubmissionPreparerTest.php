<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Services\ClaimSubmissionPreparer;
use ClaimShield\Validation\ClaimInputValidator;
use InvalidArgumentException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class ClaimSubmissionPreparerTest extends TestCase
{
    private ClaimSubmissionPreparer $preparer;

    protected function setUp(): void
    {
        $this->preparer = new ClaimSubmissionPreparer(
            new ClaimInputValidator()
        );
    }

    private static function validInput(): array
    {
        return [
            'policy_id' => '201',
            'incident_date' => '2026-01-15',
            'claim_type' => 'Water damage',
            'description' => 'A fictional household leak.',
            'claimed_amount' => '1800.00',
        ];
    }

    public function testValidCustomerSubmission(): void
    {
        $result = $this->preparer->prepare(
            ['id' => 11, 'role' => 'CUSTOMER'],
            self::validInput()
        );

        self::assertSame([
            'policy_id' => 201,
            'incident_date' => '2026-01-15',
            'claim_type' => 'Water damage',
            'description' => 'A fictional household leak.',
            'claimed_amount' => '1800.00',
        ], $result);
    }

    public function testClientControlledFieldsAreDiscarded(): void
    {
        $input = self::validInput();

        $input['customer_id'] = 999;
        $input['status_id'] = 4;
        $input['claim_number'] = 'FORGED-CLAIM';
        $input['row_version'] = 999;
        $input['actor_user_id'] = 41;
        $input['currency_code'] = 'XXX';

        $result = $this->preparer->prepare(
            ['id' => 11, 'role' => 'CUSTOMER'],
            $input
        );

        self::assertSame(
            [
                'policy_id',
                'incident_date',
                'claim_type',
                'description',
                'claimed_amount',
            ],
            array_keys($result)
        );

        self::assertArrayNotHasKey('customer_id', $result);
        self::assertArrayNotHasKey('status_id', $result);
        self::assertArrayNotHasKey('currency_code', $result);
    }

    public static function unauthorizedActors(): array
    {
        return [
            'anonymous' => [null],
            'adjuster' => [['id' => 21, 'role' => 'ADJUSTER']],
            'manager' => [['id' => 31, 'role' => 'MANAGER']],
            'admin' => [['id' => 41, 'role' => 'ADMIN']],
            'unknown role' => [['id' => 11, 'role' => 'UNKNOWN']],
            'zero user id' => [['id' => 0, 'role' => 'CUSTOMER']],
            'negative user id' => [['id' => -1, 'role' => 'CUSTOMER']],
            'missing role' => [['id' => 11]],
            'missing user id' => [['role' => 'CUSTOMER']],
        ];
    }

    #[DataProvider('unauthorizedActors')]
    public function testUnauthorizedActorIsRejected(?array $actor): void
    {
        $this->expectException(RuntimeException::class);

        $this->preparer->prepare(
            $actor,
            self::validInput()
        );
    }

    public static function invalidInputs(): array
    {
        return [
            'invalid policy' => ['policy_id', '0'],
            'oversized policy' => ['policy_id', str_repeat('9', 100)],
            'future date' => ['incident_date', '2999-01-01'],
            'invalid date' => ['incident_date', '2026-02-30'],
            'empty claim type' => ['claim_type', '  '],
            'empty description' => ['description', '  '],
            'negative amount' => ['claimed_amount', '-100'],
            'excess precision' => ['claimed_amount', '1.999'],
            'scientific notation' => ['claimed_amount', '1e3'],
        ];
    }

    #[DataProvider('invalidInputs')]
    public function testInvalidSubmissionIsRejected(
        string $field,
        mixed $value
    ): void {
        $input = self::validInput();
        $input[$field] = $value;

        $this->expectException(InvalidArgumentException::class);

        $this->preparer->prepare(
            ['id' => 11, 'role' => 'CUSTOMER'],
            $input
        );
    }

    public function testWhitespaceIsNormalized(): void
    {
        $input = self::validInput();
        $input['claim_type'] = '  Water damage  ';
        $input['description'] = '  Fictional incident.  ';

        $result = $this->preparer->prepare(
            ['id' => 11, 'role' => 'CUSTOMER'],
            $input
        );

        self::assertSame('Water damage', $result['claim_type']);
        self::assertSame('Fictional incident.', $result['description']);
    }

    public function testMonetaryPrecisionIsPreserved(): void
    {
        $input = self::validInput();
        $input['claimed_amount'] = '1234.56';

        $result = $this->preparer->prepare(
            ['id' => 11, 'role' => 'CUSTOMER'],
            $input
        );

        self::assertSame('1234.56', $result['claimed_amount']);
        self::assertIsString($result['claimed_amount']);
    }
}
