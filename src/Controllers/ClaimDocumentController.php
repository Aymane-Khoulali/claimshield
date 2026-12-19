<?php

declare(strict_types=1);

namespace ClaimShield\Controllers;

use ClaimShield\Audit\AuditRequestScope;
use ClaimShield\Audit\SecurityEvent;
use ClaimShield\Security\ClaimAccessDenied;
use ClaimShield\Security\CsrfToken;
use ClaimShield\Services\ClaimDocumentService;
use ClaimShield\Views\Portal;
use DomainException;
use Throwable;

final class ClaimDocumentController
{
    public function __construct(private readonly AuditRequestScope $scope, private readonly ClaimDocumentService $service) {}

    public function handle(array $input, ?array $file = null): void
    {
        $id = filter_var($input['id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        $roles = $file === null ? ['CUSTOMER', 'ADJUSTER', 'MANAGER'] : ['CUSTOMER'];
        $status = $this->scope->roleChecker('document')->check($roles);
        if ($status !== 200) {
            Portal::error($status, 'Access denied.');
            return;
        }
        $actor = $this->scope->authentication()->currentUser();
        if (!$id) {
            Portal::error(400, 'Invalid claim reference.');
            return;
        }
        if ($file !== null && !CsrfToken::validate($input['csrf_token'] ?? null)) {
            $this->scope->events()->record(SecurityEvent::csrfFailure($actor['id']), $this->scope->request());
            Portal::error(403, 'Invalid CSRF token.');
            return;
        }
        try {
            if ($file !== null) {
                $this->service->upload($actor, $id, $file);
                CsrfToken::rotate();
                header('Location: /claims/detail?id=' . $id, true, 303);
                return;
            }
            $documentId = filter_var($input['document_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
            if (!$documentId) {
                Portal::error(400, 'Invalid document reference.');
                return;
            }
            $document = $this->service->download($actor, $id, $documentId);
            $this->scope->events()->record(SecurityEvent::documentDownloaded($actor['id'], $documentId), $this->scope->request());
            header('Content-Type: application/octet-stream');
            header("Content-Disposition: attachment; filename*=UTF-8''" . rawurlencode($document['filename']));
            header('Content-Length: ' . strlen($document['bytes']));
            echo $document['bytes'];
        } catch (ClaimAccessDenied) {
            $this->scope->events()->record(SecurityEvent::accessDenied($actor['id'], 'claim', $id, 'RESOURCE_NOT_PERMITTED'), $this->scope->request());
            Portal::error(403, 'Access denied.');
        } catch (DomainException) {
            Portal::error(422, 'Document unavailable or invalid. PDF, JPEG and PNG files up to 5 MB are accepted.');
        } catch (Throwable $error) {
            error_log('Document operation error: ' . get_class($error));
            Portal::error(500, 'Unable to process document.');
        }
    }
}
