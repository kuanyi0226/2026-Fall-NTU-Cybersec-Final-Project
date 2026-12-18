"""Give the lab's test users fresh random passwords and record them in lab/lab.env.

No password is ever committed: lab/supabase/seed.sql creates the users with an
unknown random password, and this script (run by `make lab` and after every
`supabase db reset`) sets the passwords that RLSentry will sign in with. They
are generated on this machine and live only in lab/lab.env, which git ignores.
Existing passwords in lab/lab.env are reused, so a reset does not change them.
"""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

import psycopg

ENV = Path(__file__).resolve().parent / "lab.env"
USERS = {"A": "alice@lab.test", "B": "bob@lab.test"}


def _read(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def _value(lines: list[str], key: str) -> str:
    for line in lines:
        if line.startswith(f"{key}="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def ensure(env_path: Path = ENV) -> None:
    lines = _read(env_path)
    db_url = _value(lines, "RLSENTRY_DB_URL")
    if not db_url:
        sys.exit(f"{env_path}: RLSENTRY_DB_URL missing - run `make lab` first")
    passwords: dict[str, str] = {}
    for tag, email in USERS.items():
        key = f"RLSENTRY_USER_{tag}_PASSWORD"
        pw = _value(lines, key) or secrets.token_urlsafe(18)
        passwords[email] = pw
        lines = [ln for ln in lines if not ln.startswith(f"{key}=")] + [f"{key}={pw}"]
        if not _value(lines, f"RLSENTRY_USER_{tag}_EMAIL"):
            lines.append(f"RLSENTRY_USER_{tag}_EMAIL={email}")
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    env_path.chmod(0o600)
    with psycopg.connect(db_url, autocommit=True) as conn:
        for email, pw in passwords.items():
            conn.execute("update auth.users set encrypted_password = extensions.crypt(%s, extensions.gen_salt('bf'))"
                         " where email = %s", (pw, email))
    print(f"lab test users ready ({', '.join(USERS.values())}); passwords stored in {env_path.name}")


if __name__ == "__main__":
    ensure()
