<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

interface PolicyRepositoryInterface
{
    /**
     * Lookup scoped to the portal user ID (users.user_id, not customer_id).
     * No policy eligibility filtering. Lock only within an active transaction.
     * @return array{policy_id:int,customer_id:int,customer_user_id:int,policy_number:string,policy_type:string,policy_status:string,effective_date:string,expiry_date:string,coverage_limit:string,deductible:string,currency_code:string,premium_amount:?string}|null
     */
    public function findByIdForCustomer(int $policyId, int $customerUserId, bool $forUpdate = false): ?array;

    /**
     * @return list<array{policy_id:int,customer_id:int,customer_user_id:int,policy_number:string,policy_type:string,policy_status:string,effective_date:string,expiry_date:string,coverage_limit:string,deductible:string,currency_code:string,premium_amount:?string}>
     */
    public function listForCustomer(int $customerUserId, int $limit = 50, int $offset = 0): array;
}
