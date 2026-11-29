from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.security_lab import (
    VALID_CERT_PATH,
)
from app.crypto.ca import (
    INTERMEDIATE_CERT_PATH,
    load_certificate,
)
from app.crypto.verification import (
    verify_signature,
)


def test_end_entity_certificate_parses():
    certificate = load_certificate(
        VALID_CERT_PATH
    )

    assert isinstance(
        certificate,
        x509.Certificate,
    )


def test_end_entity_is_not_ca():
    certificate = load_certificate(
        VALID_CERT_PATH
    )

    constraints = (
        certificate.extensions
        .get_extension_for_class(
            x509.BasicConstraints
        )
        .value
    )

    assert constraints.ca is False
    assert constraints.path_length is None


def test_end_entity_uses_rsa_2048():
    certificate = load_certificate(
        VALID_CERT_PATH
    )

    public_key = certificate.public_key()

    assert isinstance(
        public_key,
        rsa.RSAPublicKey,
    )

    assert public_key.key_size == 2048


def test_end_entity_issuer_is_intermediate():
    certificate = load_certificate(
        VALID_CERT_PATH
    )

    intermediate = load_certificate(
        INTERMEDIATE_CERT_PATH
    )

    assert (
        certificate.issuer
        == intermediate.subject
    )


def test_end_entity_signature():
    certificate = load_certificate(
        VALID_CERT_PATH
    )

    intermediate = load_certificate(
        INTERMEDIATE_CERT_PATH
    )

    verify_signature(
        certificate,
        intermediate,
    )


def test_sha256_signature_algorithm():
    certificate = load_certificate(
        VALID_CERT_PATH
    )

    assert (
        certificate
        .signature_hash_algorithm
        .name
        .lower()
        == "sha256"
    )