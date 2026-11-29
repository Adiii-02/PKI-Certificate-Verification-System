from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from app.crypto.ca import (
    INTERMEDIATE_CERT_PATH,
    ROOT_CERT_PATH,
    TRUSTED_ROOT_PATH,
    load_certificate,
)
from app.crypto.verification import (
    verify_signature,
)


def test_root_ca_exists():
    assert ROOT_CERT_PATH.exists()


def test_root_ca_is_self_signed():
    root = load_certificate(
        ROOT_CERT_PATH
    )

    assert root.subject == root.issuer

    verify_signature(
        root,
        root,
    )


def test_root_ca_uses_rsa_2048():
    root = load_certificate(
        ROOT_CERT_PATH
    )

    public_key = root.public_key()

    assert isinstance(
        public_key,
        rsa.RSAPublicKey,
    )

    assert public_key.key_size == 2048


def test_root_ca_basic_constraints():
    root = load_certificate(
        ROOT_CERT_PATH
    )

    constraints = (
        root.extensions
        .get_extension_for_class(
            x509.BasicConstraints
        )
        .value
    )

    assert constraints.ca is True
    assert constraints.path_length == 1


def test_root_ca_key_usage():
    root = load_certificate(
        ROOT_CERT_PATH
    )

    key_usage = (
        root.extensions
        .get_extension_for_class(
            x509.KeyUsage
        )
        .value
    )

    assert key_usage.key_cert_sign is True
    assert key_usage.crl_sign is True


def test_root_exists_in_trust_store():
    assert TRUSTED_ROOT_PATH.exists()

    root = load_certificate(
        ROOT_CERT_PATH
    )

    trusted = load_certificate(
        TRUSTED_ROOT_PATH
    )

    assert (
        root.fingerprint(
            root.signature_hash_algorithm
        )
        ==
        trusted.fingerprint(
            trusted.signature_hash_algorithm
        )
    )


def test_intermediate_ca_exists():
    assert INTERMEDIATE_CERT_PATH.exists()


def test_intermediate_ca_signed_by_root():
    root = load_certificate(
        ROOT_CERT_PATH
    )

    intermediate = load_certificate(
        INTERMEDIATE_CERT_PATH
    )

    assert intermediate.issuer == root.subject

    verify_signature(
        intermediate,
        root,
    )


def test_intermediate_basic_constraints():
    intermediate = load_certificate(
        INTERMEDIATE_CERT_PATH
    )

    constraints = (
        intermediate.extensions
        .get_extension_for_class(
            x509.BasicConstraints
        )
        .value
    )

    assert constraints.ca is True
    assert constraints.path_length == 0


def test_intermediate_key_usage():
    intermediate = load_certificate(
        INTERMEDIATE_CERT_PATH
    )

    key_usage = (
        intermediate.extensions
        .get_extension_for_class(
            x509.KeyUsage
        )
        .value
    )

    assert key_usage.key_cert_sign is True
    assert key_usage.crl_sign is True