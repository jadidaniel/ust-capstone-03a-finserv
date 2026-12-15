import os
import tempfile

# must be set before the app modules are imported
os.environ.setdefault("LLM_MODE", "mock")
os.environ.setdefault("LOG_DIR", tempfile.mkdtemp(prefix="aml_test_logs_"))
os.environ.setdefault("RPM_LIMIT", "10000")
os.environ.setdefault("AUTH_MODE", "dev_hs256")

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_router():
    from app import llm_router

    llm_router.set_mock_responder(None)
    llm_router.BREAKER.record_success()
    yield
    llm_router.set_mock_responder(None)
