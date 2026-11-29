<?php

declare(strict_types=1);

namespace ClaimShield\Audit;

/**
 * APPLICATION security events accepted by sp_record_security_event.
 *
 * Database-only events (ROLE_ASSIGNED, PASSWORD_CHANGED, DATA_CHANGE_WITHOUT_APP_CONTEXT...)
 * are deliberately absent: they are produced by triggers and the procedure rejects them.
 * LOGIN_BLOCKED and ACCOUNT_LOCKED are not emitted in V1 (no lockout policy yet).
 */
enum SecurityEventType: string
{
    case LOGIN_SUCCESS = 'LOGIN_SUCCESS';
    case LOGIN_FAILURE = 'LOGIN_FAILURE';
    case LOGOUT = 'LOGOUT';
    case UNAUTHENTICATED_ACCESS = 'UNAUTHENTICATED_ACCESS';
    case ACCESS_DENIED = 'ACCESS_DENIED';
    case INVALID_WORKFLOW_ACTION = 'INVALID_WORKFLOW_ACTION';
    case CSRF_VALIDATION_FAILED = 'CSRF_VALIDATION_FAILED';
    case SENSITIVE_RECORD_VIEWED = 'SENSITIVE_RECORD_VIEWED';
    case DOCUMENT_DOWNLOADED = 'DOCUMENT_DOWNLOADED';
    case SECURITY_DASHBOARD_VIEWED = 'SECURITY_DASHBOARD_VIEWED';
}
