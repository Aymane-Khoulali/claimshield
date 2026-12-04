<?php

declare(strict_types=1);

namespace ClaimShield\Tests\Unit;

use ClaimShield\Validation\ClaimInputValidator;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class ClaimInputValidatorTest extends TestCase
{
    private ClaimInputValidator $validator;

    protected function setUp(): void
    {
        $this->validator = new ClaimInputValidator();
    }

    private static function validInput(): array
    {
        return [
            'policy_id' => '201',
            'incident_date' => '2026-01-15',
            'claim_type' => 'Water damage',
            'description' => 'A fictional household water leak.',
            'claimed_amount' => '1800.00',
        ];
    }

    public function testValidSubmission(): void
    {
        self::assertSame(
            [],
            $this->validator->validateSubmission(self::validInput())
        );
    }

    public static function invalidCases(): array
    {
        return [
            'missing policy' => ['policy_id', null],
            'zero policy' => ['policy_id', '0'],
            'negative policy' => ['policy_id', '-1'],
            'decimal policy' => ['policy_id', '1.5'],
            'future incident' => ['incident_date', '2999-01-01'],
            'invalid February date' => ['incident_date', '2026-02-30'],
            'malformed incident date' => ['incident_date', '15/01/2026'],
            'blank claim type' => ['claim_type', '   '],
            'oversized claim type' => ['claim_type', str_repeat('X', 61)],
            'blank description' => ['description', '  '],
            'oversized description' => ['description', str_repeat('X', 5001)],
            'negative amount' => ['claimed_amount', '-1.00'],
            'excess precision' => ['claimed_amount', '12.345'],
            'excess amount' => ['claimed_amount', '100000000000.00'],
            'scientific notation' => ['claimed_amount', '1e3'],
            'comma separator' => ['claimed_amount', '1,000.00'],
            'missing amount' => ['claimed_amount', null],
        ];
    }

    #[DataProvider('invalidCases')]
    public function testInvalidFieldIsRejected(
        string $field,
        mixed $value
    ): void {
        $input = self::validInput();
        $input[$field] = $value;

        self::assertArrayHasKey(
            $field,
            $this->validator->validateSubmission($input)
        );
    }

    public function testClientControlledIdentityFieldsAreNotValidatedAsTrusted(): void
    {
        $input = self::validInput();

        $input['customer_id'] = 999;
        $input['status_id'] = 4;
        $input['row_version'] = 999;

        self::assertSame(
            [],
            $this->validator->validateSubmission($input)
        );
    }

    public function testExtremelyLargePolicyIdIsRejected(): void
    {
        $input = self::validInput();
        $input['policy_id'] = str_repeat('9', 100);

        self::assertArrayHasKey(
            'policy_id',
            $this->validator->validateSubmission($input)
        );
    }
}
