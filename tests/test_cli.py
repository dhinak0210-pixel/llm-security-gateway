import sys
from pathlib import Path

import pytest
from sqlalchemy import select

from app import cli
from app.config import get_settings
from app.db.models import AdminUser, APIKey
from app.db.session import build_engine, build_session_factory


def test_cli_init_create_revoke_key_and_admin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db_url = f"sqlite:///{tmp_path / 'cli_test.db'}"
    monkeypatch.setenv("DATABASE_URL", db_url)
    monkeypatch.setenv("API_KEY_PEPPER", "cli-test-pepper")
    get_settings.cache_clear()
    try:
        # 1. init-db
        monkeypatch.setattr(sys, "argv", ["app.cli", "init-db"])
        cli.main()
        assert "Schema initialized" in capsys.readouterr().out

        # 2. create-key
        monkeypatch.setattr(
            sys, "argv", ["app.cli", "create-key", "--label", "svc-a", "--rate-limit", "25"]
        )
        cli.main()
        out = capsys.readouterr().out
        assert "Created API key" in out
        prefix = out.split("prefix=")[1].split(",")[0].strip()

        engine = build_engine(db_url)
        factory = build_session_factory(engine)
        with factory() as session:
            key = session.scalar(select(APIKey).where(APIKey.prefix == prefix))
            assert key is not None
            assert key.is_active is True
            assert key.rate_limit_requests == 25
            assert "gw_" not in key.key_hash  # hash only, never plaintext

        # 3. revoke-key
        monkeypatch.setattr(sys, "argv", ["app.cli", "revoke-key", "--prefix", prefix])
        cli.main()
        assert "Revoked API key" in capsys.readouterr().out
        with factory() as session:
            key = session.scalar(select(APIKey).where(APIKey.prefix == prefix))
            assert key is not None
            assert key.is_active is False

        # 4. revoke missing key fails
        monkeypatch.setattr(sys, "argv", ["app.cli", "revoke-key", "--prefix", "missing0"])
        with pytest.raises(SystemExit):
            cli.main()

        # 5. create-admin
        monkeypatch.setattr(
            sys,
            "argv",
            ["app.cli", "create-admin", "--username", "admin", "--password", "StrongPass!123"],
        )
        cli.main()
        assert "Created admin user 'admin'" in capsys.readouterr().out
        with factory() as session:
            admin = session.scalar(select(AdminUser).where(AdminUser.username == "admin"))
            assert admin is not None
            assert admin.password_hash != "StrongPass!123"

        # 6. duplicate admin fails
        with pytest.raises(SystemExit):
            cli.main()

        engine.dispose()
    finally:
        get_settings.cache_clear()
