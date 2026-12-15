class GuardrailViolation(Exception):
    """Raised when a guardrail blocks a request/response. `code` is stable and machine-readable."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code, self.message = code, message


class PolicyDenied(Exception):
    def __init__(self, reason: str, requires_hitl: bool = False) -> None:
        super().__init__(reason)
        self.reason, self.requires_hitl = reason, requires_hitl
