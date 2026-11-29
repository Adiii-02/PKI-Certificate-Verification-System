from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from app.crypto.ca import (
    INTERMEDIATE_KEY_PATH,
    generate_private_key,
    load_certificate,
    load_private_key,
)
from app.crypto.security_lab import (
    LAB_INTERMEDIATE_COPY,
    LAB_ROOT_COPY,
    TAMPERED_CERT_PATH,
    UNTRUSTED_CERT_PATH,
    UNTRUSTED_INTERMEDIATE_PATH,
    UNTRUSTED_ROOT_PATH,
    VALID_CERT_PATH,
    WRONG_SIGNATURE_CERT_PATH,
    build_end_certificate,
)
from app.crypto.verification import (
    verify_certificate_chain,
)


PROJECT_ROOT = (
    Path(__file__).resolve().parents[1]
)

TEST_OUTPUT_DIR = (
    PROJECT_ROOT
    / "storage"
    / "security_tests"
    / "pytest_generated"
)

MISSING_ISSUER_PATH = (
    TEST_OUTPUT_DIR
    / "does_not_exist_intermediate.pem"
)


def save_test_certificate(
    certificate,
    filename,
):
    """
    Save a dynamically generated X.509 certificate used
    only by the automated test suite.
    """

    TEST_OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    path = (
        TEST_OUTPUT_DIR
        / filename
    )

    path.write_bytes(
        certificate.public_bytes(
            serialization.Encoding.PEM
        )
    )

    return path


def create_time_test_certificate(
    common_name,
    not_before,
    not_after,
):
    """
    Generate a real end-entity certificate with controlled
    validity dates.

    The certificate is signed using the real Intermediate
    CA private key.
    """

    intermediate_certificate = (
        load_certificate(
            LAB_INTERMEDIATE_COPY
        )
    )

    intermediate_key = (
        load_private_key(
            INTERMEDIATE_KEY_PATH
        )
    )

    subject_key = (
        generate_private_key()
    )

    certificate = build_end_certificate(
        common_name=common_name,
        issuer_certificate=intermediate_certificate,
        issuer_key=intermediate_key,
        subject_key=subject_key,
        not_before=not_before,
        not_after=not_after,
    )

    return certificate


def test_valid_certificate_is_trusted():
    """
    A correctly signed certificate with a complete chain
    and trusted Root CA must be TRUSTED.
    """

    result = verify_certificate_chain(
        certificate_path=VALID_CERT_PATH,
        intermediate_path=LAB_INTERMEDIATE_COPY,
        root_path=LAB_ROOT_COPY,
    )

    assert (
        result["cryptographically_valid"]
        is True
    )

    assert result["trusted"] is True

    assert (
        result["final_result"]
        == "TRUSTED"
    )

    assert result["failed_check"] is None


def test_expired_certificate():
    """
    Dynamically generate a genuinely expired X.509
    certificate.

    This makes the test deterministic regardless of when
    the test suite is executed.
    """

    now = datetime.now(
        timezone.utc
    )

    certificate = (
        create_time_test_certificate(
            common_name=(
                "pytest-expired.security.test"
            ),
            not_before=(
                now
                - timedelta(days=30)
            ),
            not_after=(
                now
                - timedelta(days=1)
            ),
        )
    )

    path = save_test_certificate(
        certificate,
        "expired_test.pem",
    )

    generated_certificate = (
        load_certificate(path)
    )

    if hasattr(
        generated_certificate,
        "not_valid_after_utc",
    ):
        actual_not_after = (
            generated_certificate
            .not_valid_after_utc
        )

    else:
        actual_not_after = (
            generated_certificate
            .not_valid_after
            .replace(
                tzinfo=timezone.utc
            )
        )

    assert (
        actual_not_after
        < datetime.now(timezone.utc)
    )

    result = verify_certificate_chain(
        certificate_path=path,
        intermediate_path=LAB_INTERMEDIATE_COPY,
        root_path=LAB_ROOT_COPY,
    )

    assert (
        result["final_result"]
        == "EXPIRED"
    )

    assert (
        result["failed_check"]
        == "Validity Check"
    )

    assert result["trusted"] is False


def test_not_yet_valid_certificate():
    """
    Dynamically generate a real X.509 certificate whose
    validity period begins seven days in the future.

    This avoids relying on a static certificate that
    eventually becomes valid as time passes.
    """

    now = datetime.now(
        timezone.utc
    )

    certificate = (
        create_time_test_certificate(
            common_name=(
                "pytest-future.security.test"
            ),
            not_before=(
                now
                + timedelta(days=7)
            ),
            not_after=(
                now
                + timedelta(days=372)
            ),
        )
    )

    path = save_test_certificate(
        certificate,
        "not_yet_valid_test.pem",
    )

    generated_certificate = (
        load_certificate(path)
    )

    if hasattr(
        generated_certificate,
        "not_valid_before_utc",
    ):
        actual_not_before = (
            generated_certificate
            .not_valid_before_utc
        )

    else:
        actual_not_before = (
            generated_certificate
            .not_valid_before
            .replace(
                tzinfo=timezone.utc
            )
        )

    assert (
        actual_not_before
        > datetime.now(timezone.utc)
    )

    result = verify_certificate_chain(
        certificate_path=path,
        intermediate_path=LAB_INTERMEDIATE_COPY,
        root_path=LAB_ROOT_COPY,
    )

    assert (
        result["final_result"]
        == "NOT_YET_VALID"
    )

    assert (
        result["failed_check"]
        == "Validity Check"
    )

    assert (
        result["cryptographically_valid"]
        is False
    )

    assert result["trusted"] is False


def test_tampered_certificate_fails_signature():
    """
    A certificate whose signed data was modified after
    signing must fail cryptographic signature verification.
    """

    result = verify_certificate_chain(
        certificate_path=TAMPERED_CERT_PATH,
        intermediate_path=LAB_INTERMEDIATE_COPY,
        root_path=LAB_ROOT_COPY,
    )

    assert (
        result["final_result"]
        == "INVALID_SIGNATURE"
    )

    assert (
        result["failed_check"]
        == "Certificate Signature"
    )

    assert (
        result["cryptographically_valid"]
        is False
    )

    assert result["trusted"] is False


def test_wrong_signature():
    """
    A certificate signed using an unrelated private key
    must fail verification against the claimed issuer.
    """

    result = verify_certificate_chain(
        certificate_path=WRONG_SIGNATURE_CERT_PATH,
        intermediate_path=LAB_INTERMEDIATE_COPY,
        root_path=LAB_ROOT_COPY,
    )

    assert (
        result["final_result"]
        == "INVALID_SIGNATURE"
    )

    assert (
        result["failed_check"]
        == "Certificate Signature"
    )

    assert (
        result["cryptographically_valid"]
        is False
    )

    assert result["trusted"] is False


def test_missing_intermediate():
    """
    A certificate cannot establish its chain when the
    required Intermediate CA certificate is unavailable.
    """

    TEST_OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    if MISSING_ISSUER_PATH.exists():
        MISSING_ISSUER_PATH.unlink()

    assert not MISSING_ISSUER_PATH.exists()

    result = verify_certificate_chain(
        certificate_path=VALID_CERT_PATH,
        intermediate_path=MISSING_ISSUER_PATH,
        root_path=LAB_ROOT_COPY,
    )

    assert (
        result["final_result"]
        == "INCOMPLETE_CHAIN"
    )

    assert (
        result["failed_check"]
        == "Issuer Identification"
    )

    assert (
        result["cryptographically_valid"]
        is False
    )

    assert result["trusted"] is False


def test_untrusted_root():
    """
    A mathematically valid chain must still be UNTRUSTED
    when its Root CA is absent from the application's
    trusted-root store.
    """

    result = verify_certificate_chain(
        certificate_path=UNTRUSTED_CERT_PATH,
        intermediate_path=UNTRUSTED_INTERMEDIATE_PATH,
        root_path=UNTRUSTED_ROOT_PATH,
    )

    assert (
        result["cryptographically_valid"]
        is True
    )

    assert result["trusted"] is False

    assert (
        result["final_result"]
        == "UNTRUSTED"
    )

    assert (
        result["failed_check"]
        == "Trusted Root"
    )