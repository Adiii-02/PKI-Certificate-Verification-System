from app.crypto.security_lab import (
    VALID_CERT_PATH,
)
from app.services.openssl_service import (
    cross_validate_certificate,
    get_openssl_executable,
)


def test_openssl_is_available():
    executable = (
        get_openssl_executable()
    )

    assert executable


def test_openssl_valid_certificate():
    result = (
        cross_validate_certificate(
            certificate_path=VALID_CERT_PATH,
            application_result="TRUSTED",
        )
    )

    assert (
        result["openssl_result"]
        == "TRUSTED"
    )

    assert (
        result["comparison"]
        == "MATCH"
    )