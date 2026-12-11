"""Login attempt control system.

- Passwords are stored only as salted PBKDF2-HMAC-SHA256 hashes.
- After 3 consecutive wrong passwords the account is locked for 5 minutes.
- A successful login resets the failure counter.
- Unknown usernames get exactly the same responses as wrong passwords.
- Every attempt is appended to a log file (never containing passwords).
"""
from __future__ import annotations

import hashlib
import hmac
import math
import os
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional, Union

MAX_FAILED_ATTEMPTS = 3
LOCK_SECONDS = 5 * 60
PBKDF2_ITERATIONS = 600_000   # production value; tests pass a small number
SALT_BYTES = 16
GENERIC_FAILURE = "Invalid username or password."
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")
_DUMMY_SALT = b"\x00" * SALT_BYTES  # used so unknown users cost the same time


def hash_password(password: str, salt: bytes, iterations: int) -> bytes:
    """Return the PBKDF2-HMAC-SHA256 digest of a password."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def lock_message(seconds: int) -> str:
    return (
        "Too many failed attempts. This account is locked. "
        f"Try again in {seconds} seconds."
    )


@dataclass(frozen=True)
class LoginResult:
    ok: bool
    message: str
    retry_after: int = 0  # seconds left on a lock, 0 otherwise


class LoginSystem:
    def __init__(
        self,
        clock: Callable[[], float] = time.time,
        log_path: Optional[Union[str, Path]] = None,
        iterations: int = PBKDF2_ITERATIONS,
    ):
        self._clock = clock
        self._iterations = iterations
        self._users: dict[str, tuple[bytes, bytes]] = {}  # username -> (salt, digest)
        # Tracked for every well-formed username, known or not, so that
        # locks look identical for real and fake accounts.
        self._state: dict[str, dict] = {}
        self._log_path = Path(log_path) if log_path else None

    # ----- account management -------------------------------------------
    def register(self, username: str, password: str) -> None:
        if not USERNAME_PATTERN.match(username):
            raise ValueError("username must be 1-32 letters, digits, '_', '.', or '-'")
        if not password:
            raise ValueError("password must not be empty")
        salt = os.urandom(SALT_BYTES)
        self._users[username] = (salt, hash_password(password, salt, self._iterations))

    # ----- login ----------------------------------------------------------
    def login(self, username: str, password: str) -> LoginResult:
        now = self._clock()

        if not isinstance(username, str) or not USERNAME_PATTERN.match(username):
            hash_password(password, _DUMMY_SALT, self._iterations)  # equal timing
            self._log(now, "<invalid-username>", "failure")
            return LoginResult(False, GENERIC_FAILURE)

        state = self._state.setdefault(username, {"failures": 0, "locked_until": 0.0})

        if now < state["locked_until"]:
            remaining = math.ceil(state["locked_until"] - now)
            self._log(now, username, "locked")
            return LoginResult(False, lock_message(remaining), remaining)

        record = self._users.get(username)
        if record is None:
            hash_password(password, _DUMMY_SALT, self._iterations)  # equal timing
            matched = False
        else:
            salt, expected = record
            candidate = hash_password(password, salt, self._iterations)
            matched = hmac.compare_digest(candidate, expected)

        if matched:
            state["failures"] = 0
            state["locked_until"] = 0.0
            self._log(now, username, "success")
            return LoginResult(True, "Welcome.")

        state["failures"] += 1
        if state["failures"] >= MAX_FAILED_ATTEMPTS:
            state["failures"] = 0
            state["locked_until"] = now + LOCK_SECONDS
            self._log(now, username, "failure", note="lock-started")
            return LoginResult(False, lock_message(LOCK_SECONDS), LOCK_SECONDS)

        self._log(now, username, "failure")
        return LoginResult(False, GENERIC_FAILURE)

    # ----- logging --------------------------------------------------------
    def _log(self, now: float, username: str, result: str, note: str = "") -> None:
        """Append one line. Passwords are never passed in, so never written."""
        if self._log_path is None:
            return
        ts = datetime.fromtimestamp(now, tz=timezone.utc).isoformat(timespec="seconds")
        line = f"{ts} user={username} result={result}"
        if note:
            line += f" note={note}"
        with self._log_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")


if __name__ == "__main__":
    # Tiny interactive demo. Use throwaway passwords, never a real one.
    import getpass

    system = LoginSystem(log_path="login_attempts.log")
    system.register("demo", "demo-pass-123")
    while True:
        user = input("username (blank to quit): ").strip()
        if not user:
            break
        result = system.login(user, getpass.getpass("password: "))
        print(result.message)
