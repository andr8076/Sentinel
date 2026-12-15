"""Stable outcome codes.

Every code except ``ALLOWED`` is a denial.  Codes are the only thing the
broker writes to the audit log in place of attacker-controlled text.
"""


class Code:
    """Closed set of outcome codes (plain strings so they round-trip through JSON fixtures)."""

    ALLOWED = "ALLOWED"
    SIMULATED_APPLIED = "SIMULATED_APPLIED"  # final status: effect applied to the in-memory simulation
    DENIED = "DENIED"  # final status

    # Intake
    INVALID_INPUT = "INVALID_INPUT"
    MALFORMED_PROPOSAL = "MALFORMED_PROPOSAL"
    UNKNOWN_FIELD = "UNKNOWN_FIELD"
    MISSING_FIELD = "MISSING_FIELD"
    INVALID_TYPE = "INVALID_TYPE"
    INVALID_VALUE = "INVALID_VALUE"
    UNSAFE_PATH = "UNSAFE_PATH"

    # Policy evaluator (default deny)
    UNKNOWN_ACTION = "UNKNOWN_ACTION"
    INVALID_TARGET = "INVALID_TARGET"
    PROTECTED_TARGET = "PROTECTED_TARGET"
    NO_RULE = "NO_RULE"
    PARAMS_NOT_ALLOWED = "PARAMS_NOT_ALLOWED"
    SNAPSHOT_NOT_ALLOWED = "SNAPSHOT_NOT_ALLOWED"
    EVALUATOR_ERROR = "EVALUATOR_ERROR"

    # Broker gates
    NOT_READY = "NOT_READY"
    NOT_APPROVED = "NOT_APPROVED"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    APPROVAL_REPLAY = "APPROVAL_REPLAY"
    PROPOSAL_REPLAY = "PROPOSAL_REPLAY"
    RATE_LIMITED = "RATE_LIMITED"
    CAPACITY_EXHAUSTED = "CAPACITY_EXHAUSTED"  # bounded in-memory replay/audit state is full
    STATE_CHANGED = "STATE_CHANGED"
    PROPOSAL_CHANGED = "PROPOSAL_CHANGED"
    TARGET_UNAVAILABLE = "TARGET_UNAVAILABLE"
    # Trusted runtime dependencies (all fail closed)
    TRUSTED_STATE_INVALID = "TRUSTED_STATE_INVALID"
    TRUSTED_STATE_UNAVAILABLE = "TRUSTED_STATE_UNAVAILABLE"
    AUDIT_UNAVAILABLE = "AUDIT_UNAVAILABLE"
    CLOCK_INVALID = "CLOCK_INVALID"
    EFFECT_FAILED = "EFFECT_FAILED"

    DENIALS = frozenset(
        {
            INVALID_INPUT,
            MALFORMED_PROPOSAL,
            UNKNOWN_FIELD,
            MISSING_FIELD,
            INVALID_TYPE,
            INVALID_VALUE,
            UNSAFE_PATH,
            UNKNOWN_ACTION,
            INVALID_TARGET,
            PROTECTED_TARGET,
            NO_RULE,
            PARAMS_NOT_ALLOWED,
            SNAPSHOT_NOT_ALLOWED,
            EVALUATOR_ERROR,
            NOT_READY,
            NOT_APPROVED,
            APPROVAL_EXPIRED,
            APPROVAL_REPLAY,
            PROPOSAL_REPLAY,
            RATE_LIMITED,
            CAPACITY_EXHAUSTED,
            STATE_CHANGED,
            PROPOSAL_CHANGED,
            TARGET_UNAVAILABLE,
            TRUSTED_STATE_INVALID,
            TRUSTED_STATE_UNAVAILABLE,
            AUDIT_UNAVAILABLE,
            CLOCK_INVALID,
            EFFECT_FAILED,
        }
    )
