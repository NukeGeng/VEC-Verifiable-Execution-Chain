"""SQLite-backed keys, sessions, replay claims, and transparency-log state."""

from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import crypto
from .chain import Link
from .log_service import (
    Checkpoint,
    LogReceipt,
    LogSnapshot,
    TransparencyLog,
    sign_checkpoint,
)
from .merkle import ConsistencyProof, InclusionProof, MerkleLog


class StorageIntegrityError(RuntimeError):
    """Raised when persisted signed state fails closed integrity checks."""


class StaleStateEpochError(RuntimeError):
    """Raised when an environment tries to use state after a demo reset."""


def _blob(value: object, label: str) -> bytes:
    """Return a SQLite BLOB without coercing attacker-controlled scalar types."""
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise StorageIntegrityError(f"persisted {label} is not a BLOB")
    return bytes(value)


class SQLiteStateStore:
    """Small single-host SQLite state store with connection-per-operation."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.generation = self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path,
            timeout=5.0,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def _initialize(self) -> int:
        connection = self._connect()
        try:
            for attempt in range(20):
                try:
                    connection.execute("PRAGMA journal_mode = WAL")
                    break
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc).lower() or attempt == 19:
                        raise
                    time.sleep(0.01 * (attempt + 1))
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS state_meta (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    generation INTEGER NOT NULL CHECK(generation >= 1)
                );
                INSERT OR IGNORE INTO state_meta(singleton, generation)
                VALUES (1, 1);

                CREATE TABLE IF NOT EXISTS key_material (
                    name TEXT PRIMARY KEY,
                    private_raw BLOB NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS replay_claims (
                    nonce TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    counter INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    UNIQUE(request_id, node_id, session_id, counter)
                );

                CREATE TABLE IF NOT EXISTS log_records (
                    log_id TEXT NOT NULL,
                    position INTEGER NOT NULL CHECK(position >= 0),
                    record_json BLOB NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY(log_id, position)
                );

                CREATE TABLE IF NOT EXISTS checkpoints (
                    log_id TEXT NOT NULL,
                    tree_size INTEGER NOT NULL CHECK(tree_size >= 0),
                    checkpoint_json BLOB NOT NULL,
                    created_at REAL NOT NULL,
                    PRIMARY KEY(log_id, tree_size)
                );

                CREATE TABLE IF NOT EXISTS active_session (
                    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                    session_json BLOB NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS attestation_sessions (
                    session_id TEXT PRIMARY KEY,
                    session_json BLOB NOT NULL,
                    created_at REAL NOT NULL
                );

                PRAGMA user_version = 2;
                """
            )
            row = connection.execute(
                "SELECT generation FROM state_meta WHERE singleton = 1"
            ).fetchone()
            if row is None or type(row["generation"]) is not int:
                raise StorageIntegrityError("invalid state generation")
            generation = row["generation"]
        finally:
            connection.close()
        try:
            os.chmod(self.path.parent, 0o700)
            os.chmod(self.path, 0o600)
        except OSError:
            # Permission modes are best-effort on non-POSIX filesystems.
            pass
        return generation

    @contextmanager
    def transaction(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        """Yield one explicit read or serialized write transaction."""
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            row = connection.execute(
                "SELECT generation FROM state_meta WHERE singleton = 1"
            ).fetchone()
            if row is None or row["generation"] != self.generation:
                raise StaleStateEpochError(
                    "state belongs to an older reset epoch; rebuild the environment"
                )
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def get_or_create_private_key(self, name: str) -> Ed25519PrivateKey:
        """Atomically load or generate one stable raw Ed25519 private key."""
        if not name:
            raise ValueError("key name must be non-empty")
        with self.transaction(write=True) as connection:
            row = connection.execute(
                "SELECT private_raw FROM key_material WHERE name = ?",
                (name,),
            ).fetchone()
            if row is None:
                private_key, _ = crypto.generate_keypair()
                raw = crypto.private_key_bytes(private_key)
                connection.execute(
                    "INSERT INTO key_material(name, private_raw, created_at) "
                    "VALUES (?, ?, ?)",
                    (name, raw, time.time()),
                )
                return private_key
            try:
                raw = _blob(row["private_raw"], f"key {name!r}")
                return crypto.load_private_key(raw)
            except ValueError as exc:
                raise StorageIntegrityError(f"invalid persisted key {name!r}") from exc

    @staticmethod
    def _decode_session(value: object, label: str) -> dict[str, Any]:
        encoded = _blob(value, label)
        try:
            record = json.loads(encoded.decode("utf-8"))
            if crypto.canonical(record) != encoded or not isinstance(record, dict):
                raise ValueError("session is not canonical")
            return record
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise StorageIntegrityError(f"invalid persisted {label}") from exc

    @staticmethod
    def _session_id(record: dict[str, Any]) -> str:
        try:
            session_id = record["bundle"]["session_id"]
        except (KeyError, TypeError) as exc:
            raise ValueError("attestation session lacks a bundle session id") from exc
        if not isinstance(session_id, str) or not session_id:
            raise ValueError("attestation session id must be a non-empty string")
        return session_id

    @classmethod
    def _active_session(
        cls,
        connection: sqlite3.Connection,
    ) -> dict[str, Any] | None:
        row = connection.execute(
            "SELECT session_json FROM active_session WHERE singleton = 1"
        ).fetchone()
        return (
            None
            if row is None
            else cls._decode_session(row["session_json"], "attestation session")
        )

    @classmethod
    def _store_session(
        cls,
        connection: sqlite3.Connection,
        record: dict[str, Any],
        *,
        make_active: bool,
    ) -> None:
        encoded = crypto.canonical(record)
        session_id = cls._session_id(record)
        existing = connection.execute(
            "SELECT session_json FROM attestation_sessions WHERE session_id = ?",
            (session_id,),
        ).fetchone()
        if existing is not None:
            stored = _blob(existing["session_json"], "attestation session history")
            if stored != encoded:
                raise StorageIntegrityError(
                    "a persisted session id maps to different signed contents"
                )
        else:
            connection.execute(
                "INSERT INTO attestation_sessions("
                "session_id, session_json, created_at) VALUES (?, ?, ?)",
                (session_id, encoded, time.time()),
            )
        if make_active:
            connection.execute(
                "INSERT INTO active_session(singleton, session_json, updated_at) "
                "VALUES (1, ?, ?) "
                "ON CONFLICT(singleton) DO UPDATE SET "
                "session_json = excluded.session_json, "
                "updated_at = excluded.updated_at",
                (encoded, time.time()),
            )

    def load_active_session(self) -> dict[str, Any] | None:
        """Load a fresh copy of the active attestation-session record."""
        with self.transaction() as connection:
            return self._active_session(connection)

    def load_attestation_state(
        self,
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Read the active pointer and complete history in one DB snapshot."""
        with self.transaction() as connection:
            active = self._active_session(connection)
            rows = connection.execute(
                "SELECT session_id, session_json FROM attestation_sessions "
                "ORDER BY session_id"
            ).fetchall()
            history = []
            for row in rows:
                record = self._decode_session(
                    row["session_json"],
                    f"attestation session {row['session_id']!r}",
                )
                if self._session_id(record) != row["session_id"]:
                    raise StorageIntegrityError(
                        "session history row is indexed under the wrong id"
                    )
                history.append(record)
            return active, history

    def load_attested_session(self, session_id: str) -> dict[str, Any] | None:
        """Load one trusted historical session by its signed session id."""
        if not session_id:
            return None
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT session_json FROM attestation_sessions "
                "WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        return self._decode_session(
            row["session_json"],
            f"attestation session {session_id!r}",
        )

    def save_active_session(self, record: dict[str, Any]) -> None:
        """Persist a signed session in history and make it active."""
        with self.transaction(write=True) as connection:
            self._store_session(
                connection,
                record,
                make_active=True,
            )

    def save_attested_session(self, record: dict[str, Any]) -> None:
        """Persist signed session history without changing the active session."""
        with self.transaction(write=True) as connection:
            self._store_session(connection, record, make_active=False)

    def compare_and_swap_active_session(
        self,
        expected_session_id: str | None,
        candidate: dict[str, Any],
    ) -> tuple[bool, dict[str, Any]]:
        """Publish one rotation winner; concurrent workers adopt that winner."""
        with self.transaction(write=True) as connection:
            active = self._active_session(connection)
            active_id = None if active is None else self._session_id(active)
            if active_id != expected_session_id:
                if active is None:
                    raise StorageIntegrityError("active session disappeared during CAS")
                return False, active
            if active is not None:
                self._store_session(connection, active, make_active=False)
            self._store_session(connection, candidate, make_active=True)
            return True, candidate

    def reset_all(self) -> None:
        """Delete the local demo trust epoch; callers must rebuild all services."""
        with self.transaction(write=True) as connection:
            for table in (
                "replay_claims",
                "log_records",
                "checkpoints",
                "active_session",
                "attestation_sessions",
                "key_material",
            ):
                connection.execute(f"DELETE FROM {table}")
            connection.execute(
                "UPDATE state_meta SET generation = generation + 1 "
                "WHERE singleton = 1"
            )

    @staticmethod
    def _records(
        connection: sqlite3.Connection,
        log_id: str,
    ) -> list[bytes]:
        rows = connection.execute(
            "SELECT position, record_json FROM log_records "
            "WHERE log_id = ? ORDER BY position",
            (log_id,),
        ).fetchall()
        positions = [row["position"] for row in rows]
        if positions != list(range(len(rows))):
            raise StorageIntegrityError("persistent log positions are not contiguous")
        return [
            _blob(row["record_json"], "log record")
            for row in rows
        ]

    @staticmethod
    def _checkpoints(
        connection: sqlite3.Connection,
        log_id: str,
    ) -> list[Checkpoint]:
        rows = connection.execute(
            "SELECT checkpoint_json FROM checkpoints "
            "WHERE log_id = ? ORDER BY tree_size",
            (log_id,),
        ).fetchall()
        checkpoints: list[Checkpoint] = []
        for row in rows:
            encoded = _blob(row["checkpoint_json"], "checkpoint")
            try:
                record = json.loads(encoded.decode("utf-8"))
                if crypto.canonical(record) != encoded or not isinstance(record, dict):
                    raise ValueError("checkpoint is not canonical")
                checkpoints.append(Checkpoint.from_record(record))
            except (
                KeyError,
                TypeError,
                ValueError,
                UnicodeDecodeError,
                json.JSONDecodeError,
            ) as exc:
                raise StorageIntegrityError("invalid persisted checkpoint") from exc
        return checkpoints


class SQLiteReplayGuard:
    """Atomic multi-process replay protection using SQLite uniqueness claims."""

    def __init__(self, store: SQLiteStateStore) -> None:
        self._store = store

    def check_and_record_chain(
        self,
        request_id: str,
        chain: list[Link],
    ) -> Link | None:
        with self._store.transaction(write=True) as connection:
            return self._check_and_record_chain(connection, request_id, chain)

    def bind(self, connection: sqlite3.Connection) -> "BoundSQLiteReplayGuard":
        """Bind claims to an application transaction that also writes evidence."""
        return BoundSQLiteReplayGuard(self, connection)

    @staticmethod
    def _check_and_record_chain(
        connection: sqlite3.Connection,
        request_id: str,
        chain: list[Link],
    ) -> Link | None:
        pending_counters: set[tuple[str, str, str, int]] = set()
        pending_nonces: set[str] = set()
        for link in chain:
            counter_key = (
                request_id,
                link.node_id,
                link.session_id,
                link.counter,
            )
            if counter_key in pending_counters or link.nonce in pending_nonces:
                return link
            conflict = connection.execute(
                "SELECT 1 FROM replay_claims WHERE nonce = ? OR "
                "(request_id = ? AND node_id = ? AND session_id = ? "
                "AND counter = ?) LIMIT 1",
                (link.nonce, *counter_key),
            ).fetchone()
            if conflict is not None:
                return link
            pending_counters.add(counter_key)
            pending_nonces.add(link.nonce)

        created_at = time.time()
        connection.executemany(
            "INSERT INTO replay_claims("
            "nonce, request_id, node_id, session_id, counter, created_at"
            ") VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    link.nonce,
                    request_id,
                    link.node_id,
                    link.session_id,
                    link.counter,
                    created_at,
                )
                for link in chain
            ],
        )
        return None


class BoundSQLiteReplayGuard:
    """Replay guard whose claims commit with its caller's SQLite transaction."""

    def __init__(
        self,
        guard: SQLiteReplayGuard,
        connection: sqlite3.Connection,
    ) -> None:
        self._guard = guard
        self._connection = connection

    def check_and_record_chain(
        self,
        request_id: str,
        chain: list[Link],
    ) -> Link | None:
        return self._guard._check_and_record_chain(
            self._connection,
            request_id,
            chain,
        )


class SQLiteTransparencyLog(TransparencyLog):
    """Multi-process transparency log rebuilt from transactional SQLite state."""

    def __init__(
        self,
        store: SQLiteStateStore,
        log_key: Ed25519PrivateKey,
        log_id: str = "vec-demo",
    ) -> None:
        if not log_id:
            raise ValueError("log id must be non-empty")
        self._store = store
        self._key = log_key
        self._log_id = log_id
        with self._store.transaction() as connection:
            self._load_state(connection)

    def _load_state(
        self,
        connection: sqlite3.Connection,
    ) -> tuple[MerkleLog, list[Checkpoint]]:
        tree = MerkleLog()
        try:
            for encoded in self._store._records(connection, self._log_id):
                tree.append_canonical(encoded)
        except (TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise StorageIntegrityError("invalid persistent log record") from exc

        checkpoints = self._store._checkpoints(connection, self._log_id)
        sizes = [checkpoint.tree_size for checkpoint in checkpoints]
        if sizes != sorted(set(sizes)):
            raise StorageIntegrityError("checkpoint sizes are not monotonic")
        expected_sizes = set(range(1, len(tree) + 1))
        if not expected_sizes.issubset(sizes):
            raise StorageIntegrityError("a persisted log record lacks a checkpoint")
        if any(size > len(tree) for size in sizes):
            raise StorageIntegrityError("checkpoint exceeds persisted log size")
        for checkpoint in checkpoints:
            if not TransparencyLog.verify_checkpoint(
                checkpoint,
                self.public_key,
                expected_log_id=self._log_id,
            ) or checkpoint.root != tree.root(checkpoint.tree_size):
                raise StorageIntegrityError("persisted checkpoint verification failed")
        return tree, checkpoints

    def __len__(self) -> int:
        with self._store.transaction() as connection:
            tree, _ = self._load_state(connection)
            return len(tree)

    @property
    def log_id(self) -> str:
        return self._log_id

    @property
    def public_key(self):
        return self._key.public_key()

    def append_and_checkpoint(
        self,
        record: Any,
        *,
        connection: sqlite3.Connection | None = None,
    ) -> LogReceipt:
        encoded = crypto.canonical(record)
        if connection is not None:
            return self._append_encoded(connection, encoded)
        with self._store.transaction(write=True) as owned_connection:
            return self._append_encoded(owned_connection, encoded)

    def _append_encoded(
        self,
        connection: sqlite3.Connection,
        encoded: bytes,
    ) -> LogReceipt:
        tree, _ = self._load_state(connection)
        index = tree.append_canonical(encoded)
        checkpoint = sign_checkpoint(
            self._key,
            self._log_id,
            len(tree),
            tree.root(),
        )
        now = time.time()
        connection.execute(
            "INSERT INTO log_records(log_id, position, record_json, created_at) "
            "VALUES (?, ?, ?, ?)",
            (self._log_id, index, encoded, now),
        )
        connection.execute(
            "INSERT INTO checkpoints("
            "log_id, tree_size, checkpoint_json, created_at"
            ") VALUES (?, ?, ?, ?)",
            (
                self._log_id,
                checkpoint.tree_size,
                crypto.canonical(checkpoint.to_record()),
                now,
            ),
        )
        proof = tree.inclusion_proof(index, checkpoint.tree_size)
        return LogReceipt(index=index, proof=proof, checkpoint=checkpoint)

    def append_record(self, record: Any) -> tuple[int, InclusionProof]:
        receipt = self.append_and_checkpoint(record)
        return receipt.index, receipt.proof

    def checkpoint(self) -> Checkpoint:
        with self._store.transaction(write=True) as connection:
            tree, checkpoints = self._load_state(connection)
            if checkpoints and checkpoints[-1].tree_size == len(tree):
                return checkpoints[-1]
            checkpoint = sign_checkpoint(
                self._key,
                self._log_id,
                len(tree),
                tree.root(),
            )
            connection.execute(
                "INSERT INTO checkpoints("
                "log_id, tree_size, checkpoint_json, created_at"
                ") VALUES (?, ?, ?, ?)",
                (
                    self._log_id,
                    checkpoint.tree_size,
                    crypto.canonical(checkpoint.to_record()),
                    time.time(),
                ),
            )
            return checkpoint

    @property
    def latest_checkpoint(self) -> Checkpoint | None:
        with self._store.transaction() as connection:
            _, checkpoints = self._load_state(connection)
            return checkpoints[-1] if checkpoints else None

    def checkpoint_at_size(self, tree_size: int) -> Checkpoint | None:
        with self._store.transaction() as connection:
            _, checkpoints = self._load_state(connection)
            return next(
                (item for item in checkpoints if item.tree_size == tree_size),
                None,
            )

    def checkpoint_history(self) -> tuple[Checkpoint, ...]:
        with self._store.transaction() as connection:
            _, checkpoints = self._load_state(connection)
            return tuple(checkpoints)

    def snapshot(self) -> LogSnapshot:
        """Read records and checkpoints from one coherent SQLite snapshot."""
        with self._store.transaction() as connection:
            tree, checkpoints = self._load_state(connection)
            return LogSnapshot(
                tree.canonical_records(),
                tuple(checkpoints),
            )

    def get_record(self, index: int) -> Any:
        with self._store.transaction() as connection:
            tree, _ = self._load_state(connection)
            return tree.get_record(index)

    def iter_records(self) -> Iterator[Any]:
        with self._store.transaction() as connection:
            tree, _ = self._load_state(connection)
            records = tuple(tree.get_record(index) for index in range(len(tree)))
        return iter(records)

    def current_root(self) -> str:
        with self._store.transaction() as connection:
            tree, _ = self._load_state(connection)
            return tree.root()

    def root_at(self, tree_size: int) -> str:
        with self._store.transaction() as connection:
            tree, _ = self._load_state(connection)
            return tree.root(tree_size)

    def inclusion_proof(
        self,
        index: int,
        tree_size: int | None = None,
    ) -> InclusionProof:
        with self._store.transaction() as connection:
            tree, _ = self._load_state(connection)
            return tree.inclusion_proof(index, tree_size)

    def consistency_proof(
        self,
        old_size: int,
        new_size: int | None = None,
    ) -> ConsistencyProof:
        with self._store.transaction() as connection:
            tree, _ = self._load_state(connection)
            return tree.consistency_proof(old_size, new_size)
