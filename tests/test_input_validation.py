import pytest

from app.crypto.certificate import (
    validate_common_name,
    validate_dns_name,
)


@pytest.mark.parametrize(
    "value",
    [
        "server.local",
        "Aditya User",
        "user_01",
        "web-server",
    ],
)
def test_valid_common_names(value):
    assert validate_common_name(
        value
    ) == value


@pytest.mark.parametrize(
    "value",
    [
        "",
        "!",
        "<script>alert(1)</script>",
        "../../secret",
    ],
)
def test_invalid_common_names(value):
    with pytest.raises(
        ValueError
    ):
        validate_common_name(
            value
        )


@pytest.mark.parametrize(
    "value",
    [
        "server.local",
        "www.example.test",
        "api.internal.local",
    ],
)
def test_valid_dns_names(value):
    assert validate_dns_name(
        value
    ) == value.lower()


@pytest.mark.parametrize(
    "value",
    [
        "",
        "bad name.local",
        "https://server.local",
        "../server.local",
    ],
)
def test_invalid_dns_names(value):
    with pytest.raises(
        ValueError
    ):
        validate_dns_name(
            value
        )