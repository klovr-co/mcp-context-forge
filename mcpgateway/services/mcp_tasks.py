# -*- coding: utf-8 -*-
"""Location: ./mcpgateway/services/mcp_tasks.py
Copyright contributors to the MCP-CONTEXT-FORGE project
SPDX-License-Identifier: Apache-2.0

MCP Tasks passthrough (the ``io.modelcontextprotocol/tasks`` extension, MCP 2026-07-28).

A modern upstream may answer a ``tools/call`` with a task. The client then polls it with
``tasks/get``, answers its questions with ``tasks/update`` and stops it with ``tasks/cancel``.
With ``mcp_tasks_enabled`` the gateway relays the client's declaration of the extension
upstream, hands the client a random handle in place of the upstream's task id, and keeps
one row per handle: who made the task, and the tool, gateway and upstream login the call
ran on.

A ``tasks/*`` request reaches the upstream only from the same person, token team scope and
server address, and only through the tool's whole access path again. That path must lead
to the same tool on the same gateway and put the same login on the request, or the gateway
refuses it. Every refusal looks the same to the caller: ``-32602`` "Task not found". Once
the request reaches the upstream, the upstream's own answer or error goes back as it came.

The login is worked out at call time from the credentials the call really goes out on:
- a per-person stored token (the gateway and the user it belongs to) with that stored login's
  generation. A generation counts only for the stored token it was recorded for: a token stored
  any other way than by a token refresh with Tasks on (a fresh authorization, or anything written
  while Tasks were off) gets a new generation the next time it is read (``stored_login_pair``),
  and a refresh with Tasks on carries the generation over (``keep_login_generation``). So no
  sign-in, with Tasks on or off, runs Tasks code, and no handle outlives the token it ran on;
- admin-set credentials every caller shares, by a keyed digest of the stored credential, so
  replacing the key changes the login;
- plus a keyed digest of the gateway's TLS client certificate, key and CA when it has them.
A ``tool_pre_invoke`` plugin that swaps in another stored login's token names which one in its
result metadata (``upstream_login``: gateway id and user); the gateway adds the generation.
Anything else can't be bound and doesn't relay Tasks, so the call runs inline: credentials the
caller sent, a plugin's change of credentials that names no stored login, token exchange, the
Vault token backend, and keys sent as query parameters.

The tables sit on their own ``MetaData`` and are created on first use, outside the Alembic chain.
"""

# Standard
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
from typing import Any, Awaitable, Callable, Dict, List, Literal, Optional, Tuple

# Third-Party
from mcp.shared.exceptions import MCPError
import mcp_types as types
from pydantic import ConfigDict, Field
from sqlalchemy import and_, Column, DateTime, delete, func, inspect, JSON, MetaData, select, String, Table, Text, update
from sqlalchemy.engine import Row
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session

TASK_METHODS = ("tasks/get", "tasks/update", "tasks/cancel")
HANDLE_PREFIX = "task-"
# Where a tool_pre_invoke plugin that put another stored login's token on a call names it: {"gateway_id": ..., "user": ...}.
UPSTREAM_LOGIN = "upstream_login"
# Credential kinds a task can be bound to, besides a per-person stored token.
SHARED_AUTH_TYPES = frozenset({"none", "basic", "bearer", "authheaders"})
# Each poll costs a handle lookup, the tool's access checks and an upstream round trip.
MIN_POLL_INTERVAL_MS = 2000
MAX_TTL = timedelta(days=7)


class TaskParams(types.RequestParams):
    """Params of ``tasks/get``, ``tasks/update`` and ``tasks/cancel``."""

    task_id: str = Field(alias="taskId")
    input_responses: Optional[types.InputResponses] = Field(default=None, alias="inputResponses")


class UpstreamTaskRequest(types.Request[TaskParams, str]):
    """A ``tasks/*`` request to an upstream; its ``Mcp-Name`` header carries the task id, as the spec requires."""

    params: TaskParams
    name_param = "taskId"


class UpstreamTask(types.Result):
    """An upstream's task answer to ``tools/call``: the fields the gateway reads. The rest pass through as they came."""

    model_config = ConfigDict(extra="allow")

    result_type: Literal["task"] = Field(alias="resultType")
    task_id: str = Field(alias="taskId", min_length=1, max_length=512)
    status: Literal["working", "input_required", "completed", "failed", "cancelled"]
    ttl_ms: Optional[int] = Field(default=None, alias="ttlMs")


@dataclass(frozen=True)
class TaskBinding:
    """Where a tool call goes after resolution and plugins: the tool, its gateway, and the upstream login on it."""

    gateway_id: str
    tool_id: str
    upstream_login: Optional[str]


@dataclass(frozen=True)
class TaskOperation:
    """A ``tasks/*`` request the gateway forwards: the method, the upstream's own task id, and where the task was made."""

    method: str
    upstream_task_id: str
    binding: TaskBinding


@dataclass(frozen=True)
class GatewayCredentials:
    """The credentials a call carries as the gateway set them, before any the caller sent and any a plugin chose.

    ``stored_login`` is a per-person stored token, as (gateway id, user); ``shared_digest`` a keyed
    digest of admin-set credentials every caller shares. Neither: credentials a task can't be bound to.
    """

    stored_login: Optional[Tuple[str, str]] = None
    shared_digest: Optional[str] = None
    transport_digest: Optional[str] = None  # keyed digest of the gateway's TLS client identity (certificate, key, CA), when it has one


def credential_digest(key: str, credential: Any) -> str:
    """Return a keyed digest of an admin-set credential: it names the credential without showing it.

    Args:
        key: The gateway's encryption secret.
        credential: The stored credential (headers or an OAuth client configuration).

    Returns:
        32 hex characters; another credential gives another digest.

    Examples:
        >>> credential_digest("k", {"Authorization": "Bearer a"}) == credential_digest("k", {"Authorization": "Bearer a"})
        True
        >>> credential_digest("k", {"Authorization": "Bearer a"}) == credential_digest("k", {"Authorization": "Bearer b"})
        False
    """
    message = json.dumps(credential, sort_keys=True, default=str).encode()
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()[:32]


def gateway_credentials(
    key: str,
    auth_type: Optional[str],
    grant_type: Optional[str],
    oauth_config: Any,
    credential_headers: Dict[str, str],
    gateway_id: str,
    user: Optional[str],
    stored_token_used: bool,
    token_backend: str,
    transport: Optional[Dict[str, Optional[str]]] = None,
) -> GatewayCredentials:
    """Say which credentials a call carries, from how the gateway set them.

    Args:
        key: The gateway's encryption secret, for digests.
        auth_type: The gateway's auth type.
        grant_type: Its OAuth grant type, for OAuth.
        oauth_config: Its OAuth configuration.
        credential_headers: The outbound headers the gateway set from its own settings and stores.
        gateway_id: The gateway's id.
        user: The user the call's stored token was read for.
        stored_token_used: Whether the call carries a stored per-person token (an authorization code grant's).
        token_backend: Where per-person tokens are kept (``db`` or ``vault``).
        transport: The gateway's TLS client identity: ``client_cert``, ``client_key`` and ``ca_certificate``.

    Returns:
        The credentials; empty when a task can't be bound to them.

    Examples:
        >>> gateway_credentials("k", "oauth", "authorization_code", {}, {}, "g1", "Ann@Example.com", True, "db").stored_login
        ('g1', 'ann@example.com')
        >>> gateway_credentials("k", "bearer", None, None, {"Authorization": "Bearer a"}, "g1", "ann@example.com", False, "db").shared_digest is not None
        True
        >>> gateway_credentials("k", "oauth", "token-exchange", {}, {}, "g1", "ann@example.com", False, "db")
        GatewayCredentials(stored_login=None, shared_digest=None, transport_digest=None)
        >>> gateway_credentials("k", "bearer", None, None, {}, "g1", "ann@example.com", False, "vault")
        GatewayCredentials(stored_login=None, shared_digest=None, transport_digest=None)
    """
    if token_backend == "vault":  # nosec B105 - per-user secrets Vault keeps: no generation to bind to
        return GatewayCredentials()
    identity = {k: v for k, v in (transport or {}).items() if v}
    tls = credential_digest(key, identity) if identity else None
    if auth_type == "oauth" and grant_type == "authorization_code":
        return GatewayCredentials(stored_login=(gateway_id, user.lower()), transport_digest=tls) if stored_token_used and user else GatewayCredentials()
    if auth_type == "oauth" and grant_type == "client_credentials":
        return GatewayCredentials(shared_digest=credential_digest(key, oauth_config), transport_digest=tls)
    if (auth_type or "none") in SHARED_AUTH_TYPES:
        return GatewayCredentials(shared_digest=credential_digest(key, credential_headers), transport_digest=tls)
    return GatewayCredentials()


async def bound_login(
    db: Session,
    credentials: GatewayCredentials,
    caller_credentials: bool,
    gateway_headers: Dict[str, str],
    outbound_headers: Dict[str, str],
    plugin_metadata: Optional[Dict[str, Any]],
    decrypt: Callable[[str], Awaitable[Optional[str]]],
) -> Optional[str]:
    """Name the login a call goes out on, after the ``tool_pre_invoke`` plugins ran, so a task stays on it.

    A stored login's generation is the one current for the very token on the call: one statement
    reads the stored token and its generation together (``stored_login_pair``), a generation counts
    only for the stored token it was recorded for, and the token the call carries must be that stored
    token. A refresh carries the generation over in the transaction that stores the refreshed token,
    and never rewrites a row a newer authorization stored (the token backend's refresh). A token the
    call carries that the store no longer holds (a refresh or a sign-in in between) can't be bound.

    A plugin that put another stored login's token on the call names that stored login, its
    gateway id and user, under ``upstream_login``. The name is trusted to say which stored login
    the plugin used; the token on the call is still compared with that stored login's token, so a
    name that doesn't match the token makes the call unbound.

    Args:
        db: A session on the gateway's database.
        credentials: The credentials the gateway set (``gateway_credentials``).
        caller_credentials: Whether the caller's request supplied any outbound headers.
        gateway_headers: The outbound headers before the plugins.
        outbound_headers: The outbound headers after the plugins.
        plugin_metadata: The plugins' combined result metadata, or None with no plugin hooked.
        decrypt: Turns a stored token into the token sent upstream.

    Returns:
        ``stored:<gateway id>:<user>:<generation>`` or ``shared:<digest>``, with ``:tls:<digest>``
        for a gateway with a TLS client identity; None when a task can't be bound to the call.
    """
    if caller_credentials:
        return None
    named = (plugin_metadata or {}).get(UPSTREAM_LOGIN)
    named = (named["gateway_id"], named["user"].lower()) if isinstance(named, dict) and isinstance(named.get("gateway_id"), str) and isinstance(named.get("user"), str) else None
    tls = f":tls:{credentials.transport_digest}" if credentials.transport_digest else ""
    if outbound_headers != gateway_headers:
        stored = named  # a plugin changed the credentials: only the stored login it names can be bound
    elif named is not None and named != credentials.stored_login:
        return None
    elif credentials.stored_login is None:
        return f"shared:{credentials.shared_digest}{tls}" if credentials.shared_digest else None
    else:
        stored = credentials.stored_login
    if stored is None:
        return None
    pair = stored_login_pair(db, *stored)
    on_call = next((v for k, v in outbound_headers.items() if k.lower() == "authorization"), None)
    if pair is None or on_call is None or on_call != f"Bearer {await decrypt(pair[0])}":
        return None
    return f"stored:{stored[0]}:{stored[1]}:{pair[1]}{tls}"

@dataclass(frozen=True)
class TaskOwner:
    """Who may use a handle: the person, their token's team scope, and the server address they called."""

    email: Optional[str]
    token_teams: Optional[List[str]]
    server_id: Optional[str]

    def key(self) -> tuple:
        """Return the owner as stored, with the teams in a fixed order.

        Returns:
            ``(email, sorted teams or None, server id)``.

        Examples:
            >>> TaskOwner("a@example.com", ["t2", "t1"], None).key()
            ('a@example.com', ['t1', 't2'], None)
        """
        return (self.email, None if self.token_teams is None else sorted(self.token_teams), self.server_id)


def task_not_found() -> MCPError:
    """Return the error for every handle the caller may not use, so a refusal never shows that a handle exists.

    Returns:
        The ``-32602`` error the spec gives for an unknown task.
    """
    return MCPError(code=types.INVALID_PARAMS, message="Task not found")


_metadata = MetaData()
# The name carries the schema version: a column change takes a new name, so an older table is left alone and its handles answer "Task not found".
task_handles = Table(
    "mcp_task_handles_v2",
    _metadata,
    Column("id", String(64), primary_key=True),
    Column("upstream_task_id", String(512), nullable=False),
    Column("tool_name", String(767), nullable=False),
    Column("tool_id", String(64), nullable=False),
    Column("gateway_id", String(64), nullable=False),
    Column("upstream_login", String(512), nullable=False),
    # The call's arguments outside the tool's own input schema (the gateway's own, such as an account choice):
    # tool_pre_invoke plugins see them again on every tasks/* request, so they can choose as they did for the call.
    Column("gateway_arguments", JSON, nullable=False),
    Column("owner_email", String(255)),
    Column("token_teams", JSON),
    Column("server_id", String(64)),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False, index=True),
)
# A stored login's generation (a gateway and the user its stored token belongs to), with a digest of the stored token it
# was recorded for. Same versioning rule as the handles: v1 kept no digest, and its generations are never read.
login_generations = Table(
    "mcp_login_generations_v2",
    _metadata,
    Column("gateway_id", String(64), primary_key=True),
    Column("user_email", String(255), primary_key=True),
    Column("generation", String(64), nullable=False),
    Column("token_digest", String(64), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)
# The gateway's own stored per-person tokens (oauth_tokens), only the columns read here; never created by this module.
stored_tokens = Table(
    "oauth_tokens",
    MetaData(),
    Column("gateway_id", String(36)),
    Column("app_user_email", String(255)),
    Column("access_token", Text),
)
_ready_binds: set = set()


def _ensure_table(db: Session) -> None:
    """Create the tables once per database, tolerating another worker creating them at the same moment.

    Args:
        db: A session on the gateway's database.

    Raises:
        DatabaseError: A table could not be created and does not exist.
    """
    bind = db.get_bind()
    if bind in _ready_binds:
        return
    for table in (task_handles, login_generations):
        try:
            table.create(bind, checkfirst=True)
        except DatabaseError:
            if not inspect(bind).has_table(table.name):
                raise
    _ready_binds.add(bind)


def _token_digest(stored_token: str) -> str:
    """Name a stored token as stored without keeping it. Stored tokens are encrypted with a fresh nonce, so every write differs.

    Args:
        stored_token: The token as the gateway stores it.

    Returns:
        32 hex characters.

    Examples:
        >>> _token_digest("a") == _token_digest("a"), _token_digest("a") == _token_digest("b")
        (True, False)
    """
    return hashlib.sha256(stored_token.encode()).hexdigest()[:32]


def _login_key(gateway_id: str, user: str) -> Any:
    """Return the condition that picks a stored login's generation row.

    Args:
        gateway_id: The gateway the stored token is for.
        user: The user it belongs to.

    Returns:
        A SQL condition.
    """
    return and_(login_generations.c.gateway_id == gateway_id, login_generations.c.user_email == user.lower())


def _start_generation(db: Session, gateway_id: str, user: str, stored_token: str, recorded: Optional[str]) -> None:
    """Give a stored login a new generation for the token it stores now, unless another worker has just done so.

    The write happens only while the row still holds what the caller read (``recorded``, or no row), so two
    workers that read the same newly stored token at once agree on one generation.

    Args:
        db: A session on the gateway's database (Postgres or SQLite).
        gateway_id: The gateway the stored token is for.
        user: The user it belongs to.
        stored_token: The token stored now, as stored.
        recorded: The token digest the row held when read; None when there was no row.
    """
    values = {"generation": secrets.token_urlsafe(12), "token_digest": _token_digest(stored_token), "updated_at": datetime.now(timezone.utc)}
    if recorded is not None:
        db.execute(update(login_generations).where(_login_key(gateway_id, user), login_generations.c.token_digest == recorded).values(**values))
        return
    if db.get_bind().dialect.name == "postgresql":
        # Third-Party
        from sqlalchemy.dialects.postgresql import insert  # pylint: disable=import-outside-toplevel
    else:
        # Third-Party
        from sqlalchemy.dialects.sqlite import insert  # pylint: disable=import-outside-toplevel
    keys = [login_generations.c.gateway_id, login_generations.c.user_email]
    db.execute(insert(login_generations).values(gateway_id=gateway_id, user_email=user.lower(), **values).on_conflict_do_nothing(index_elements=keys))


def stored_login_pair(db: Session, gateway_id: str, user: str) -> Optional[Tuple[str, str]]:
    """Read a stored login's token (as stored) and its generation in one statement, so the two belong together.

    A generation counts only for the stored token it was recorded for. When the stored token is another one (a fresh
    authorization stored it, or anything did while Tasks were off), the login gets a new generation here first, which
    ends the tasks bound to the old one. A stored login read for the first time gets its first generation the same way.

    Args:
        db: A session on the gateway's database.
        gateway_id: The gateway the stored token is for.
        user: The user it belongs to.

    Returns:
        (stored token, generation), or None when there isn't exactly one stored token, or it changed again meanwhile.
    """
    _ensure_table(db)
    joined = stored_tokens.outerjoin(login_generations, and_(login_generations.c.gateway_id == stored_tokens.c.gateway_id, login_generations.c.user_email == func.lower(stored_tokens.c.app_user_email)))
    pair = (
        select(stored_tokens.c.access_token, login_generations.c.generation, login_generations.c.token_digest)
        .select_from(joined)
        .where(stored_tokens.c.gateway_id == gateway_id, func.lower(stored_tokens.c.app_user_email) == user.lower())
    )
    for _ in range(2):
        rows = db.execute(pair).all()
        if len(rows) != 1 or not rows[0].access_token:
            return None
        token, generation, recorded = rows[0]
        if recorded == _token_digest(token):
            return token, generation
        _start_generation(db, gateway_id, user, token, recorded)
        db.commit()
    return None


def keep_login_generation(db: Session, gateway_id: str, user: str, refreshed_token: str) -> None:
    """Carry a stored login's generation over to its refreshed token, in the transaction that stores it (a token refresh with Tasks on).

    Only a generation recorded for the token the refresh replaces is carried over. One recorded for another token
    belongs to a write the refresh never saw, so the next read starts a new generation instead.

    Args:
        db: A session on the gateway's database, in the transaction that stores the refreshed token, before it does.
        gateway_id: The gateway the stored token is for.
        user: The user it belongs to.
        refreshed_token: The refreshed token, as it will be stored.
    """
    _ensure_table(db)
    replaced = db.execute(select(stored_tokens.c.access_token).where(stored_tokens.c.gateway_id == gateway_id, func.lower(stored_tokens.c.app_user_email) == user.lower())).scalar()
    if not replaced:
        return
    carried = and_(_login_key(gateway_id, user), login_generations.c.token_digest == _token_digest(replaced))
    db.execute(update(login_generations).where(carried).values(token_digest=_token_digest(refreshed_token), updated_at=datetime.now(timezone.utc)))


def create_handle(db: Session, task: UpstreamTask, binding: TaskBinding, tool_name: str, gateway_arguments: Dict[str, Any], owner: TaskOwner) -> str:
    """Store a new handle for an upstream task and commit it, so a ``tasks/get`` on any worker finds it.

    The handle lives as long as the upstream keeps the task, at most ``MAX_TTL``. Expired rows are deleted here.

    Args:
        db: A session on the gateway's database.
        task: The upstream's task answer.
        binding: The tool, gateway and upstream login the call ran on; its login is never None here.
        tool_name: The tool the caller called, as the caller named it.
        gateway_arguments: The call's arguments outside the tool's own input schema.
        owner: Who made the call.

    Returns:
        The handle: ``task-`` and 22 random URL-safe characters.
    """
    _ensure_table(db)
    now = datetime.now(timezone.utc)
    ttl = MAX_TTL if task.ttl_ms is None else min(timedelta(milliseconds=max(task.ttl_ms, 0)), MAX_TTL)
    handle = HANDLE_PREFIX + secrets.token_urlsafe(16)
    email, token_teams, server_id = owner.key()
    db.execute(delete(task_handles).where(task_handles.c.expires_at < now))
    db.execute(
        task_handles.insert().values(
            id=handle,
            upstream_task_id=task.task_id,
            tool_name=tool_name,
            tool_id=binding.tool_id,
            gateway_id=binding.gateway_id,
            upstream_login=binding.upstream_login,
            gateway_arguments=gateway_arguments,
            owner_email=email,
            token_teams=token_teams,
            server_id=server_id,
            created_at=now,
            expires_at=now + ttl,
        )
    )
    db.commit()
    return handle


def load_handle(db: Session, handle: str, owner: TaskOwner) -> Optional[Row]:
    """Return a handle's row when it has not expired and ``owner`` made it.

    Args:
        db: A session on the gateway's database.
        handle: The handle the caller sent.
        owner: Who is asking.

    Returns:
        The row, or None for an unknown, expired or someone else's handle.
    """
    if not handle.startswith(HANDLE_PREFIX):
        return None
    _ensure_table(db)
    row = db.execute(select(task_handles).where(task_handles.c.id == handle, task_handles.c.expires_at > datetime.now(timezone.utc))).first()
    if row is None or (row.owner_email, row.token_teams, row.server_id) != owner.key():
        return None
    return row


def for_client(answer: Dict[str, Any], handle: str) -> Dict[str, Any]:
    """Return an upstream's task answer as the client sees it.

    A task carries the gateway's handle in place of the upstream's id and asks for polls
    no more often than ``MIN_POLL_INTERVAL_MS``. The upstream's ``serverInfo`` stamp is
    dropped, so the gateway stamps its own. Every other field passes through as it came.

    Args:
        answer: The upstream's ``tools/call``, ``tasks/get``, ``tasks/update`` or ``tasks/cancel`` result.
        handle: The handle the client knows the task by.

    Returns:
        A new dictionary for the client.

    Examples:
        >>> for_client({"taskId": "up-1", "status": "working", "pollIntervalMs": 250}, "task-x")
        {'taskId': 'task-x', 'status': 'working', 'pollIntervalMs': 2000}
        >>> for_client({"resultType": "complete", "_meta": {types.SERVER_INFO_META_KEY: {"name": "up"}}}, "task-x")
        {'resultType': 'complete'}
    """
    view = dict(answer)
    if "taskId" in view:
        view["taskId"] = handle
        interval = view.get("pollIntervalMs")
        view["pollIntervalMs"] = max(interval if isinstance(interval, int) else 0, MIN_POLL_INTERVAL_MS)
    meta = view.get("_meta")
    if isinstance(meta, dict) and types.SERVER_INFO_META_KEY in meta:
        meta = {k: v for k, v in meta.items() if k != types.SERVER_INFO_META_KEY}
        if meta:
            view["_meta"] = meta
        else:
            del view["_meta"]
    return view
