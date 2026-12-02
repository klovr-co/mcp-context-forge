# -*- coding: utf-8 -*-
"""Location: ./mcpgateway/utils/listed_titles.py
Copyright contributors to the MCP-CONTEXT-FORGE project
SPDX-License-Identifier: Apache-2.0

Tool titles a ``tool_list`` plugin set for one listing.

A plugin may give a listed tool another title for the caller, for example to put
the service's name in front of it ("Slack: Send message"). The tool's name, and
what is stored, stay the same; only the listing's ``title`` (and
``annotations.title``, when the tool has one) change.
"""

# Standard
from contextvars import ContextVar
from typing import Any, Dict, Optional

_listed: ContextVar[Optional[Dict[str, str]]] = ContextVar("listed_titles", default=None)


def listed_titles(per_tool: Optional[Dict[str, str]]) -> None:
    """Set the titles for the listing being built in this context.

    Args:
        per_tool: {tool id: title}, or None to keep every tool's own title.

    Examples:
        >>> listed_titles({"t1": "Slack: Send message"})
        >>> with_listed_title({"name": "send", "title": "Send message"}, "t1")["title"]
        'Slack: Send message'
        >>> listed_titles(None)
    """
    _listed.set(per_tool)


def with_listed_title(payload: Dict[str, Any], tool_id: Optional[Any]) -> Dict[str, Any]:
    """Put the listing's title for ``tool_id`` on a serialized tool, if a plugin set one.

    ``annotations`` is copied before its ``title`` changes, so the stored tool is never touched.

    Args:
        payload: The tool as it is about to be sent (``name``, ``title``, ``annotations``...).
        tool_id: The tool's id.

    Returns:
        The same payload, with ``title`` (and ``annotations.title`` when present) replaced.

    Examples:
        >>> listed_titles({"t1": "Slack: Send message"})
        >>> out = with_listed_title({"name": "send", "annotations": {"title": "Send message", "readOnlyHint": False}}, "t1")
        >>> out["title"], out["annotations"]
        ('Slack: Send message', {'title': 'Slack: Send message', 'readOnlyHint': False})
        >>> with_listed_title({"name": "other"}, "t2")
        {'name': 'other'}
        >>> listed_titles(None)
    """
    title = (_listed.get() or {}).get(str(tool_id)) if tool_id is not None else None
    if not title:
        return payload
    payload["title"] = title
    annotations = payload.get("annotations")
    if isinstance(annotations, dict) and annotations.get("title"):
        payload["annotations"] = {**annotations, "title": title}
    return payload


def own_title(tool: Any) -> Optional[str]:
    """A tool's title as stored: its ``title``, else ``annotations.title``.

    Args:
        tool: ORM row, ``ToolRead`` or anything with those attributes.

    Returns:
        The title, or None when the tool has none.

    Examples:
        >>> from types import SimpleNamespace
        >>> own_title(SimpleNamespace(title=None, annotations={"title": "Search"}))
        'Search'
        >>> own_title(SimpleNamespace()) is None
        True
    """
    title = getattr(tool, "title", None)
    if isinstance(title, str) and title:
        return title
    annotations = getattr(tool, "annotations", None)
    title = annotations.get("title") if isinstance(annotations, dict) else None
    return title if isinstance(title, str) and title else None
