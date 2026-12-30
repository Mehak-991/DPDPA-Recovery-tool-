"""Administrative command line for tenants and data sources.

    python -m backend.admin tenant create --name "Acme" [--id UUID]
    python -m backend.admin tenant list
    python -m backend.admin source add --tenant UUID --name "CRM" --type postgresql \\
        --environment production [--region ap-south-1] [--vault-ref vault:kv/crm#reader]
    python -m backend.admin source list --tenant UUID

It uses the Core's ``DATABASE_URL`` and needs a migrated PostgreSQL. Whoever may run it can
administer every tenant, so restrict access to the host, the container and the setting.
Creations are audited as ``cli:<operating system user>``; ``--operator NAME`` adds who the
person says they are (useful where people share one account, such as in a container).

Passwords and connection strings are never accepted. ``source add`` prints a template for the
agent's sources file; the password belongs only in the agent's environment.

Exit codes: 0 done, 1 unexpected error, 2 usage or configuration error, 3 request refused,
4 database unreachable or not migrated. Errors never repeat what was typed.
"""

import argparse
import json
import os
import re
import sys
from collections.abc import Callable, Sequence
from typing import Final, NoReturn

from pydantic import ValidationError
from sqlalchemy.orm import Session

from backend.admin.provisioning import ProvisioningError, ProvisioningService, SourceInfo
from backend.agent_gateway.preflight import DatabaseNotReady, wait_for_database
from backend.common.config import describe_settings_error, get_settings
from backend.orchestrator.errors import ScanPersistenceError

EXIT_OK: Final = 0
EXIT_ERROR: Final = 1
EXIT_USAGE: Final = 2
EXIT_REFUSED: Final = 3
EXIT_DATABASE: Final = 4
DEFAULT_PORTS: Final = {"postgresql": 5432, "mysql": 3306}


class _Parser(argparse.ArgumentParser):
    """argparse repeats rejected values in its messages; a mistyped command could contain a
    password, so only option names are reported."""

    def error(self, message: str) -> NoReturn:
        if message.startswith("the following arguments are required: "):
            safe = message
        elif match := re.match(r"argument (--?[a-z-]+):", message):
            safe = f"invalid value for {match[1]}"
        else:
            safe = "invalid command line"
        self.exit(EXIT_USAGE, f"error: {safe}; see --help\n")


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="python -m backend.admin",
        description="Create and list tenants and data sources.",
        allow_abbrev=False,
    )
    parser.add_argument("--operator", help="who you are, for the audit log (self-declared)")
    areas = parser.add_subparsers(dest="area", required=True, metavar="{tenant,source}")

    tenant = areas.add_parser("tenant", allow_abbrev=False).add_subparsers(
        dest="action", required=True, metavar="{create,list}"
    )
    create = tenant.add_parser("create", help="create a tenant", allow_abbrev=False)
    create.add_argument("--name", required=True)
    create.add_argument("--id", help="UUID used in the identity provider's tenant claim")
    tenant.add_parser("list", help="list tenants", allow_abbrev=False)

    source = areas.add_parser("source", allow_abbrev=False).add_subparsers(
        dest="action", required=True, metavar="{add,list}"
    )
    add = source.add_parser("add", help="add a data source", allow_abbrev=False)
    add.add_argument("--tenant", required=True, help="tenant id (UUID)")
    add.add_argument("--name", required=True)
    add.add_argument("--type", required=True, help="postgresql or mysql")
    add.add_argument("--environment", required=True, help="for example production")
    add.add_argument("--region")
    add.add_argument("--vault-ref", help="pointer to the secret, never the secret itself")
    listing = source.add_parser("list", help="list a tenant's sources", allow_abbrev=False)
    listing.add_argument("--tenant", required=True, help="tenant id (UUID)")
    return parser


def os_actor() -> str:
    """The real operating system user. Environment variables such as ``USER`` are not used:
    the caller could set them to anything."""
    if sys.platform == "win32":
        name = os.getlogin()
    else:
        import pwd

        uid = os.getuid()
        try:
            name = pwd.getpwuid(uid).pw_name
        except KeyError:
            name = f"uid-{uid}"
    return "cli:" + (re.sub(r"[^A-Za-z0-9_.-]", "_", name)[:100] or "unknown")


def agent_template(source: SourceInfo) -> str:
    """An entry for the agent's sources file, without any secret."""
    entry: dict[str, object] = {
        "type": source.type,
        "host": "CHANGE-ME",
        "port": DEFAULT_PORTS[source.type],
        "database": "CHANGE-ME",
        "username": "CHANGE-ME",
        "password_env": f"DPDPA_SRC_{source.source_id.hex[:8].upper()}_PASSWORD",
    }
    if source.type == "postgresql":
        entry["sslmode"] = "verify-full"
    return json.dumps({"sources": {str(source.source_id): entry}}, indent=2)


def _run(args: argparse.Namespace, service: ProvisioningService) -> None:
    if args.area == "tenant" and args.action == "create":
        print(f"tenant created: {service.create_tenant(args.name, args.id).tenant_id}")
    elif args.area == "tenant":
        for tenant in service.list_tenants():
            print(f"{tenant.tenant_id}\t{tenant.name}")
    elif args.action == "add":
        source = service.add_source(
            args.tenant,
            args.name,
            args.type,
            args.environment,
            region=args.region,
            vault_ref=args.vault_ref,
        )
        print(f"data source created: {source.source_id}")
        print("\nEntry for the agent's sources file (DPDPA_AGENT_SOURCES_FILE):")
        print(agent_template(source))
        print("\nUse a read-only database account. Set its password only in the agent's")
        print("environment, in the variable named by password_env.")
        if source.type == "mysql":
            print("The agent does not enforce TLS for MySQL: use a protected network.")
    else:
        for source in service.list_sources(args.tenant):
            vault = "vault-ref:set" if source.vault_ref_set else "vault-ref:none"
            print(
                f"{source.source_id}\t{source.type}\t{source.environment}\t"
                f"{source.region or '-'}\t{vault}\t{source.name}"
            )


def main(
    argv: Sequence[str] | None = None, *, session_factory: Callable[[], Session] | None = None
) -> int:
    args = _parser().parse_args(argv)
    try:
        settings = get_settings()
    except ValidationError as exc:
        print(describe_settings_error(exc), file=sys.stderr)
        return EXIT_USAGE
    if session_factory is None:
        if not (settings.ops_database_url or settings.database_url):
            print("configuration error: DATABASE_URL is not set", file=sys.stderr)
            return EXIT_USAGE
        from backend.store.database import get_ops_session_factory  # needs a URL

        session_factory = get_ops_session_factory()
    try:
        with session_factory() as session:
            engine = session.get_bind().engine
        wait_for_database(engine, timeout_seconds=0, restricted_login=settings.is_production)
        _run(args, ProvisioningService(session_factory, actor=os_actor(), operator=args.operator))
    except DatabaseNotReady as exc:
        print(f"error: database {exc.reason}; nothing was changed", file=sys.stderr)
        return EXIT_USAGE if exc.reason == "not_postgresql" else EXIT_DATABASE
    except ProvisioningError as exc:
        print(f"refused ({exc.code}): {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except ScanPersistenceError:
        print("error: the database refused the change; nothing was changed", file=sys.stderr)
        return EXIT_DATABASE
    except Exception as exc:  # never a traceback: it can carry submitted values
        print(f"error: unexpected {type(exc).__name__}; nothing was changed", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
