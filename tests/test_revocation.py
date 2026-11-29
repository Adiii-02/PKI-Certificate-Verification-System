from pathlib import Path

from cryptography import x509

from app.crypto.ca import (
    INTERMEDIATE_CERT_PATH,
    ROOT_CERT_PATH,
    load_certificate,
)
from app.crypto.crl import (
    CRL_PATH,
    load_crl,
)
from app.crypto.verification import (
    verify_certificate_chain,
    verify_crl_signature,
)
from app.db import (
    close_db_connection,
    get_db_connection,
)


def get_revoked_certificate():
    connection = None
    cursor = None

    try:
        connection = get_db_connection()

        cursor = connection.cursor(
            dictionary=True
        )

        cursor.execute(
            """
            SELECT
                id,
                common_name,
                certificate_path,
                serial_number,
                status
            FROM certificates
            WHERE status = 'REVOKED'
            ORDER BY id
            LIMIT 1
            """
        )

        return cursor.fetchone()

    finally:
        if cursor is not None:
            cursor.close()

        if connection is not None:
            close_db_connection(
                connection
            )


def test_crl_exists():
    assert CRL_PATH.exists()


def test_crl_parses():
    crl = load_crl(
        CRL_PATH
    )

    assert isinstance(
        crl,
        x509.CertificateRevocationList,
    )


def test_crl_issuer_is_intermediate():
    crl = load_crl(
        CRL_PATH
    )

    intermediate = load_certificate(
        INTERMEDIATE_CERT_PATH
    )

    assert (
        crl.issuer
        == intermediate.subject
    )


def test_crl_signature():
    crl = load_crl(
        CRL_PATH
    )

    intermediate = load_certificate(
        INTERMEDIATE_CERT_PATH
    )

    verify_crl_signature(
        crl,
        intermediate,
    )


def test_revoked_certificate_exists():
    certificate = get_revoked_certificate()

    assert certificate is not None
    assert certificate["status"] == "REVOKED"


def test_revoked_serial_is_in_crl():
    certificate_record = (
        get_revoked_certificate()
    )

    assert certificate_record is not None

    certificate_path = Path(
        certificate_record[
            "certificate_path"
        ]
    )

    certificate = load_certificate(
        certificate_path
    )

    crl = load_crl(
        CRL_PATH
    )

    revoked_entry = (
        crl.get_revoked_certificate_by_serial_number(
            certificate.serial_number
        )
    )

    assert revoked_entry is not None


def test_revoked_certificate_result():
    certificate_record = (
        get_revoked_certificate()
    )

    assert certificate_record is not None

    result = verify_certificate_chain(
        certificate_path=Path(
            certificate_record[
                "certificate_path"
            ]
        ),
        intermediate_path=INTERMEDIATE_CERT_PATH,
        root_path=ROOT_CERT_PATH,
        crl_path=CRL_PATH,
    )

    assert result[
        "cryptographically_valid"
    ] is True

    assert result["trusted"] is False

    assert result[
        "final_result"
    ] == "REVOKED"

    assert result[
        "failed_check"
    ] == "Revocation Status"