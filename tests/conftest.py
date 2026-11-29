import pytest

from app.crypto.security_lab import (
    EXPIRED_CERT_PATH,
    FUTURE_CERT_PATH,
    LAB_INTERMEDIATE_COPY,
    LAB_ROOT_COPY,
    MISSING_INTERMEDIATE_CERT_PATH,
    TAMPERED_CERT_PATH,
    UNTRUSTED_CERT_PATH,
    UNTRUSTED_INTERMEDIATE_PATH,
    UNTRUSTED_ROOT_PATH,
    VALID_CERT_PATH,
    WRONG_SIGNATURE_CERT_PATH,
)


REQUIRED_LAB_FILES = [
    VALID_CERT_PATH,
    EXPIRED_CERT_PATH,
    FUTURE_CERT_PATH,
    TAMPERED_CERT_PATH,
    WRONG_SIGNATURE_CERT_PATH,
    MISSING_INTERMEDIATE_CERT_PATH,
    UNTRUSTED_CERT_PATH,
    UNTRUSTED_INTERMEDIATE_PATH,
    UNTRUSTED_ROOT_PATH,
    LAB_INTERMEDIATE_COPY,
    LAB_ROOT_COPY,
]


@pytest.fixture(scope="session", autouse=True)
def require_security_lab():
    """
    Ensure Step 8 Security Lab certificates exist before testing.

    We intentionally do not regenerate the user's existing PKI.
    """

    missing = [
        str(path)
        for path in REQUIRED_LAB_FILES
        if not path.exists()
    ]

    if missing:
        pytest.fail(
            "Security Test Lab files are missing. "
            "Generate them from /security-lab first.\n"
            + "\n".join(missing)
        )