from pathlib import Path

from app import create_app
from app.crypto.ca import (
    INTERMEDIATE_KEY_PATH,
    ROOT_KEY_PATH,
)


PROJECT_ROOT = (
    Path(__file__).resolve().parents[1]
)


def test_env_is_gitignored():
    gitignore = (
        PROJECT_ROOT
        / ".gitignore"
    ).read_text(
        encoding="utf-8"
    )

    assert ".env" in gitignore


def test_virtual_environment_is_gitignored():
    gitignore = (
        PROJECT_ROOT
        / ".gitignore"
    ).read_text(
        encoding="utf-8"
    )

    assert ".venv/" in gitignore


def test_root_private_key_exists_only_on_filesystem():
    assert ROOT_KEY_PATH.exists()

    assert (
        "storage"
        in str(ROOT_KEY_PATH)
    )


def test_intermediate_private_key_exists_only_on_filesystem():
    assert INTERMEDIATE_KEY_PATH.exists()

    assert (
        "storage"
        in str(INTERMEDIATE_KEY_PATH)
    )


def test_private_keys_are_not_in_templates():
    template_directory = (
        PROJECT_ROOT
        / "app"
        / "templates"
    )

    combined = ""

    for path in template_directory.rglob(
        "*.html"
    ):
        combined += path.read_text(
            encoding="utf-8"
        ).lower()

    assert "root_ca_key.pem" not in combined

    assert (
        "intermediate_ca_key.pem"
        not in combined
    )


def test_flask_upload_limit():
    app = create_app()

    assert (
        app.config[
            "MAX_CONTENT_LENGTH"
        ]
        == 2 * 1024 * 1024
    )


def test_secret_key_is_configured():
    app = create_app()

    assert app.config[
        "SECRET_KEY"
    ]