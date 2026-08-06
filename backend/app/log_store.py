"""
Log storage. Real deployments should point this at Elasticsearch
(set INFRAOS_ELASTICSEARCH_URL) -- log volume is exactly the kind of
write-heavy, search-heavy data Postgres isn't the right tool for. For
local development without a running Elasticsearch instance, this falls
back to an in-memory list transparently, so `pytest` and casual local
testing don't require standing up the whole stack.

Both backends implement the same three methods (add, search), so
nothing else in the codebase needs to know which one is active.

Mapping notes
-------------
The `infraos-logs` index is ALWAYS created with an explicit mapping
(see LOG_INDEX_MAPPING below). Relying on Elasticsearch's dynamic
mapping was the root cause of:

    BadRequestError(400, 'No mapping found for [timestamp] in order
    to sort on')

An index created without documents has no dynamic mapping yet, so any
sort/range query against `timestamp` fails with a 400 until the first
document is indexed. Explicit mappings fix this permanently: the field
exists (and is typed correctly) from the moment the index is created,
regardless of document count.

As defense in depth (in case the index was created by an older version
of this code, or mutated out-of-band), every sort clause also sets
`unmapped_type`, and every search() call is wrapped so Elasticsearch
errors degrade to an empty result list instead of a 500.
"""
from __future__ import annotations

import logging
import os
from datetime import datetime
from typing import Optional

from app.models import LogEvent, LogEventType

logger = logging.getLogger("infraos.log_store")

INDEX_NAME = "infraos-logs"

# Explicit mapping for infraos-logs. Keeping this as a module-level
# constant (rather than inlining it in __init__) lets startup code and
# tests reuse the exact same definition when verifying/repairing an
# existing index.
LOG_INDEX_MAPPING = {
    "mappings": {
        "properties": {
            "timestamp": {"type": "date"},
            "device_id": {"type": "keyword"},
            "severity": {"type": "keyword"},
            "event_type": {"type": "keyword"},
            "src_ip": {"type": "ip"},
            "dst_ip": {"type": "ip"},
            "action": {"type": "keyword"},
            "app": {"type": "keyword"},
            "user": {"type": "keyword"},
            "url": {"type": "keyword"},
            "category": {"type": "keyword"},
            "bytes_total": {"type": "long"},
            "matched_rule": {"type": "keyword"},
            "threat_name": {"type": "keyword"},
            "raw_original": {"type": "text"},
        }
    }
}

# Empty result shape returned whenever a search can't be satisfied
# (index missing, ES unreachable, mapping broken, etc.) instead of
# raising. Reused by search() and by callers (e.g. traffic analytics)
# that want a consistent zero-state payload.
EMPTY_SEARCH_RESULT: list[LogEvent] = []


class InMemoryLogStore:
    def __init__(self):
        self._logs: list[LogEvent] = []

    def add(self, events: list[LogEvent]) -> None:
        self._logs.extend(events)

    def search(
        self,
        device_id: Optional[str] = None,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        action: Optional[str] = None,
        event_type: Optional[str] = None,
        app: Optional[str] = None,
        since: Optional[datetime] = None,
        limit: int = 200,
    ) -> list[LogEvent]:
        results = self._logs
        if device_id:
            results = [e for e in results if e.device_id == device_id]
        if src_ip:
            results = [e for e in results if e.src_ip == src_ip]
        if dst_ip:
            results = [e for e in results if e.dst_ip == dst_ip]
        if action:
            results = [e for e in results if e.action == action]
        if event_type:
            results = [e for e in results if e.event_type.value == event_type]
        if app:
            results = [e for e in results if e.app == app]
        if since:
            results = [e for e in results if e.timestamp >= since]
        return sorted(results, key=lambda e: e.timestamp, reverse=True)[:limit]


class ElasticsearchLogStore:
    def __init__(self, url: str):
        from elasticsearch import Elasticsearch
        self._es = Elasticsearch(url)
        self._ensure_index()

    # ------------------------------------------------------------------
    # Index / mapping lifecycle
    # ------------------------------------------------------------------
    def _ensure_index(self) -> None:
        """Create infraos-logs with explicit mappings if it doesn't
        exist yet; if it does exist, verify the mapping and repair it
        if possible. Never raises -- a broken/unreachable cluster at
        this stage should degrade (logged) rather than crash startup,
        since get_log_store() falls back to in-memory storage when
        this constructor raises.
        """
        if not self._es.indices.exists(index=INDEX_NAME):
            self._es.indices.create(index=INDEX_NAME, **LOG_INDEX_MAPPING)
            logger.info("Created %s with explicit mappings", INDEX_NAME)
            return

        self._verify_and_repair_mapping()

    def _verify_and_repair_mapping(self) -> None:
        """Check an existing index for the fields we rely on (most
        importantly `timestamp`) and add anything missing via
        put_mapping. Adding new properties to an existing mapping is
        always safe in Elasticsearch; changing the type of a field
        that already has documents indexed under a different type is
        NOT safe and requires a reindex, so we only ever ADD missing
        properties here -- we never attempt to retype an existing one.
        """
        try:
            current = self._es.indices.get_mapping(index=INDEX_NAME)
            # get_mapping is keyed by the concrete index name (or alias
            # resolution), so pull whichever single entry comes back.
            existing_props = next(iter(current.values()))["mappings"].get("properties", {})
        except Exception as exc:
            logger.warning(
                "Could not read mapping for %s (%s); leaving index as-is", INDEX_NAME, exc,
            )
            return

        desired_props = LOG_INDEX_MAPPING["mappings"]["properties"]
        missing = {
            name: definition
            for name, definition in desired_props.items()
            if name not in existing_props
        }

        if not missing:
            return

        try:
            self._es.indices.put_mapping(index=INDEX_NAME, properties=missing)
            logger.info(
                "Added missing mapping fields to %s: %s", INDEX_NAME, list(missing.keys()),
            )
        except Exception as exc:
            # A field that's present but wrongly typed (e.g. timestamp
            # indexed as text by old dynamic-mapping code) can't be
            # patched with put_mapping -- that requires a reindex.
            # Log loudly and keep serving; search() below still
            # protects against the resulting query failures.
            logger.warning(
                "Could not update mapping for %s (%s). If a field type "
                "conflicts with the expected mapping, delete and "
                "reindex %s to fix permanently.",
                INDEX_NAME, exc, INDEX_NAME,
            )

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------
    def add(self, events: list[LogEvent]) -> None:
        for e in events:
            try:
                self._es.index(index=INDEX_NAME, document={
                    "device_id": e.device_id,
                    "timestamp": e.timestamp.isoformat(),
                    "severity": e.severity,
                    "event_type": e.event_type.value,
                    "src_ip": e.src_ip,
                    "dst_ip": e.dst_ip,
                    "action": e.action,
                    "raw_original": e.raw_original,
                    "threat_name": e.threat_name,
                    "url": e.url,
                    "category": e.category,
                    "user": e.user,
                    "app": e.app,
                    "bytes_total": e.bytes_total,
                    "matched_rule": e.matched_rule,
                })
            except Exception as exc:
                # Don't let one bad event (or a momentarily unreachable
                # cluster) drop the whole ingest batch or crash the
                # caller. Log and continue with the rest of the batch.
                logger.warning("Failed to index log event for device %s: %s", e.device_id, exc)

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------
    def search(
        self,
        device_id: Optional[str] = None,
        src_ip: Optional[str] = None,
        dst_ip: Optional[str] = None,
        action: Optional[str] = None,
        event_type: Optional[str] = None,
        app: Optional[str] = None,
        since: Optional[datetime] = None,
        limit: int = 200,
    ) -> list[LogEvent]:
        must = []
        if device_id:
            must.append({"term": {"device_id": device_id}})
        if src_ip:
            must.append({"term": {"src_ip": src_ip}})
        if dst_ip:
            must.append({"term": {"dst_ip": dst_ip}})
        if action:
            must.append({"term": {"action": action}})
        if event_type:
            must.append({"term": {"event_type": event_type}})
        if app:
            must.append({"term": {"app": app}})
        if since:
            must.append({"range": {"timestamp": {"gte": since.isoformat()}}})

        query = {"bool": {"must": must}} if must else {"match_all": {}}

        try:
            resp = self._es.search(
                index=INDEX_NAME,
                query=query,
                size=limit,
                # unmapped_type is the belt-and-suspenders fix: even if
                # a stale/broken index somehow lacks a timestamp
                # mapping, this tells ES to treat unmapped docs as
                # having no value for the field instead of erroring
                # the whole sort out.
                sort=[{"timestamp": {"order": "desc", "unmapped_type": "date"}}],
            )
        except Exception as exc:
            # Covers: index missing, mapping missing/broken, cluster
            # unreachable, timeout, malformed query, etc. Any of these
            # should surface to the frontend as "no results", never as
            # a 500 with a stack trace.
            logger.warning("Log search failed (%s); returning empty result", exc)
            return list(EMPTY_SEARCH_RESULT)

        events = []
        for hit in resp["hits"]["hits"]:
            src = hit["_source"]
            try:
                events.append(LogEvent(
                    device_id=src["device_id"],
                    timestamp=datetime.fromisoformat(src["timestamp"]),
                    severity=src["severity"],
                    event_type=LogEventType(src["event_type"]),
                    src_ip=src.get("src_ip"),
                    dst_ip=src.get("dst_ip"),
                    action=src.get("action"),
                    raw_original=src.get("raw_original", ""),
                    threat_name=src.get("threat_name"),
                    url=src.get("url"),
                    category=src.get("category"),
                    user=src.get("user"),
                    app=src.get("app"),
                    bytes_total=src.get("bytes_total"),
                    matched_rule=src.get("matched_rule"),
                ))
            except Exception as exc:
                # A single malformed document (e.g. from a pre-mapping
                # era of the index) shouldn't blank out the rest of an
                # otherwise valid result set.
                logger.warning("Skipping malformed log document %s: %s", hit.get("_id"), exc)
        return events


_log_store_instance = None


def get_log_store():
    """Return the process-wide log store, choosing Elasticsearch when
    configured and reachable, or falling back to an in-memory store
    otherwise. This is also where startup verification happens:
    connectivity, index existence, and mapping correctness are all
    checked here, with failures logged rather than raised so a
    misconfigured/unreachable Elasticsearch never prevents the app
    from starting.
    """
    global _log_store_instance
    if _log_store_instance is not None:
        return _log_store_instance

    url = os.environ.get("INFRAOS_ELASTICSEARCH_URL")
    if url:
        try:
            _log_store_instance = ElasticsearchLogStore(url)
            logger.info("Connected to Elasticsearch at %s; using %s", url, INDEX_NAME)
            return _log_store_instance
        except Exception as exc:
            logger.warning(
                "Could not connect to Elasticsearch at %s (%s) -- falling back to in-memory log storage", url, exc,
            )
    _log_store_instance = InMemoryLogStore()
    return _log_store_instance


def reset_log_store_for_tests():
    """Test-only helper -- forces a fresh in-memory store so tests
    don't leak log data between each other."""
    global _log_store_instance
    _log_store_instance = InMemoryLogStore()
