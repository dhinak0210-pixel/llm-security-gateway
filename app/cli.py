"""CLI utilities for initializing schema, managing API keys, and creating admin users."""

import argparse
import getpass

from sqlalchemy import select

from app.auth import generate_api_key, hash_password
from app.config import get_settings
from app.db.models import AdminUser, APIKey
from app.db.session import build_engine, build_session_factory, init_schema


def main() -> None:
    parser = argparse.ArgumentParser(description="LLM Security Gateway Admin CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="Create database schema if not present")

    create_key_p = sub.add_parser("create-key", help="Generate and store a hashed API key")
    create_key_p.add_argument("--label", required=True, help="Human-readable owner/service label")
    create_key_p.add_argument("--rate-limit", type=int, default=None, help="Per-window override")

    revoke_key_p = sub.add_parser("revoke-key", help="Revoke an API key by its prefix")
    revoke_key_p.add_argument("--prefix", required=True, help="8-char key prefix")

    create_admin_p = sub.add_parser("create-admin", help="Create a dashboard admin user")
    create_admin_p.add_argument("--username", required=True)
    create_admin_p.add_argument("--password", default=None, help="Prompts securely if omitted")

    args = parser.parse_args()
    settings = get_settings()
    engine = build_engine(settings.database_url)
    init_schema(engine)
    session_factory = build_session_factory(engine)

    if args.command == "init-db":
        print(f"Schema initialized for {settings.database_url}")
    elif args.command == "create-key":
        generated = generate_api_key(settings.api_key_pepper)
        with session_factory() as session:
            session.add(
                APIKey(
                    prefix=generated.prefix,
                    key_hash=generated.key_hash,
                    label=args.label,
                    rate_limit_requests=args.rate_limit,
                    is_active=True,
                )
            )
            session.commit()
        print(f"Created API key (prefix={generated.prefix}, label={args.label})")
        print(f"Save this key now (it will NOT be shown again): {generated.plaintext}")
    elif args.command == "revoke-key":
        with session_factory() as session:
            key = session.scalar(select(APIKey).where(APIKey.prefix == args.prefix))
            if key is None:
                raise SystemExit(f"No API key found with prefix '{args.prefix}'")
            key.is_active = False
            session.commit()
        print(f"Revoked API key prefix={args.prefix}")
    elif args.command == "create-admin":
        password = args.password or getpass.getpass("Admin password: ")
        if len(password) < 8:
            raise SystemExit("Password must be at least 8 characters.")
        with session_factory() as session:
            existing = session.scalar(select(AdminUser).where(AdminUser.username == args.username))
            if existing is not None:
                raise SystemExit(f"Admin user '{args.username}' already exists.")
            session.add(
                AdminUser(
                    username=args.username,
                    password_hash=hash_password(password),
                    is_active=True,
                )
            )
            session.commit()
        print(f"Created admin user '{args.username}'")


if __name__ == "__main__":
    main()
