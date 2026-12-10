<?php

declare(strict_types=1);

namespace ClaimShield\Repositories;

use PDO;

final class MySqlPolicyRepository extends MySqlRepositorySupport implements PolicyRepositoryInterface
{
    private const SELECT = 'SELECT p.policy_id, p.customer_id, c.user_id AS customer_user_id,
        p.policy_number, p.policy_type, p.policy_status, p.effective_date, p.expiry_date,
        p.coverage_limit, p.deductible, p.currency_code, p.premium_amount
        FROM policies p JOIN customers c ON c.customer_id = p.customer_id';

    private function policy(array $row): array
    {
        return $this->normalize($row, ['policy_id', 'customer_id', 'customer_user_id'],
            ['coverage_limit', 'deductible', 'premium_amount']);
    }

    public function findByIdForCustomer(int $policyId, int $customerUserId, bool $forUpdate = false): ?array
    {
        if ($forUpdate) {
            $this->requireTransaction();
        }
        $row = $this->query(self::SELECT . ' WHERE p.policy_id = :policy AND c.user_id = :user'
            . ($forUpdate ? ' FOR UPDATE' : ''), ['policy' => $policyId, 'user' => $customerUserId])->fetch(PDO::FETCH_ASSOC);
        return $row === false ? null : $this->policy($row);
    }

    public function listForCustomer(int $customerUserId, int $limit = 50, int $offset = 0): array
    {
        $rows = $this->query(self::SELECT . ' WHERE c.user_id = :user ORDER BY p.policy_id DESC LIMIT :limit OFFSET :offset',
            ['user' => $customerUserId] + $this->page($limit, $offset))->fetchAll(PDO::FETCH_ASSOC);
        return array_map($this->policy(...), $rows);
    }
}
