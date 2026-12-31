"""Bounded detection state. Only the authenticated tenant and endpoint own it."""

import hashlib
import json
from datetime import datetime, timezone

from .windows_path import normalize_windows_path, extract_windows_executable_path

LEVELS = ("info", "low", "medium", "high", "critical")
LIMIT = 4096


def digest(*parts):
    return hashlib.sha256(
        json.dumps(parts, default=str, separators=(",", ":")).encode()
    ).hexdigest()


def norm(value):
    return str(value if value is not None else "").strip().casefold()


def path(value):
    return norm(normalize_windows_path(value) or value)


def command(value):
    raw = str(value or "").strip()
    exe = extract_windows_executable_path(raw)
    if not exe:
        return raw
    # Fold the executable path only. Arguments can be case sensitive.
    if raw.startswith('"') and '"' in raw[1:]:
        return [path(exe), raw.split('"', 2)[2].strip()]
    if raw.lower().startswith(exe.lower()):
        return [path(exe), raw[len(exe) :].strip()]
    return raw


def identity(t):
    source = t["source"]
    if source == "process":
        return [
            t.get("process_pid"),
            t.get("process_started"),
            norm(t.get("process_name")),
            path(t.get("process_exe")),
            norm(t.get("process_username")),
            t.get("parent_pid"),
            norm(t.get("parent_process_name")),
            command(t.get("process_cmdline")),
            t.get("file_hash_sha256"),
        ]
    if source == "service":
        return [
            norm(t.get("service_base_name") or t.get("service_name")),
            command(t.get("service_binary_path")),
            norm(t.get("service_account")),
            norm(t.get("service_start_type")),
            t.get("file_hash_sha256"),
        ]
    if source == "startup":
        return [
            norm(t.get("startup_source")),
            norm(t.get("startup_name")),
            norm(t.get("startup_user_context")),
            norm(t.get("startup_registry_key_path")),
            command(t.get("startup_command")),
            path(t.get("startup_executable_path")),
            t.get("task_actions"),
            t.get("file_hash_sha256"),
        ]
    return [
        t.get("event_log_source"),
        t.get("event_log_event_id"),
        t.get("event_log_record_id"),
        t.get("event_timestamp"),
    ]


def fingerprint(agent, rule, t, suppression):
    entity = t.get("change_identity") or identity(t)
    if rule == "EV-001":
        entity = t["auth_group"]
    return digest(
        agent.organization_id,
        agent.id,
        rule,
        t["source"],
        entity,
        suppression.suppression_id if suppression else None,
    )


def compute_state_update(agent_id, organization_id, detection_state, records, boundaries):
    """Compute the bounded detection state without touching the ORM object.

    Ingestion used to mutate ``agent.detection_state`` inside the long
    telemetry transaction, which forced an ``UPDATE agents`` on every
    service/startup/eventlog batch. That row lock collided with concurrent
    heartbeats and other requests while detection CPU work ran. The pure
    function lets the caller persist the state in a short transaction after
    the telemetry/alert transaction commits.
    """
    import copy

    state = copy.deepcopy(dict(detection_state or {}))
    if state.get("org") != organization_id:
        state = {"org": organization_id}
    changes = []
    dirty = False
    for t, (size, slot) in zip(records, boundaries, strict=True):
        source = t["source"]
        if source == "eventlog" and t.get("event_log_event_id") == 4625:
            fields = t.get("extracted") or {}
            if norm(t.get("event_log_source")) != "security":
                continue
            # Classic EventLog 4625 v0 carries the target and IP in ordered inserts.
            inserts = fields.get("string_inserts")
            if not isinstance(inserts, list) or len(inserts) != 21:
                inserts = [None] * 21
            account = norm(
                fields.get("target_user_name")
                or fields.get("target_username")
                or fields.get("user_name")
                or inserts[5]
            )
            domain = norm(fields.get("target_domain_name") or inserts[6])
            address = norm(fields.get("ip_address") or fields.get("source_ip") or inserts[19])
            if account in ("", "-") and address in ("", "-"):
                continue
            group = digest(domain, account, address)
            times = state.setdefault("auth", {})
            if not t.get("event_timestamp"):
                continue
            when = datetime.fromisoformat(str(t["event_timestamp"]).replace("Z", "+00:00"))
            stamp = when.replace(tzinfo=when.tzinfo or timezone.utc).timestamp()
            if stamp > datetime.now(timezone.utc).timestamp() + 300:
                continue
            recent = sorted([*times.get(group, []), stamp])[-5:]
            times[group] = recent
            if len(times) > 256:
                del times[min(times, key=lambda k: times[k][-1])]
            t["auth_group"] = group
            t["failed_auth_burst"] = (
                len(recent) == 5 and recent[-1] - recent[0] <= 300 and stamp >= recent[0]
            )
            dirty = True
            continue
        if source not in ("service", "startup") or size is None:
            continue
        # Discovery and partial snapshots never authorize or infer absence.
        flag = "is_new_service" if source == "service" else "is_new_startup_entry"
        t[flag] = False
        if (
            type(size) is not int
            or not 1 <= size <= LIMIT
            or type(slot) is not int
            or not 0 <= slot < size
        ):
            continue
        stamp = datetime.fromisoformat(t["collected_at"].replace("Z", "+00:00"))
        stamp = stamp.replace(tzinfo=stamp.tzinfo or timezone.utc).timestamp()
        if stamp > datetime.now(timezone.utc).timestamp() + 300:
            continue
        bucket = state.setdefault(source, {})
        if stamp <= bucket.get("time", 0):
            continue
        pending = bucket.get("pending", {})
        if stamp < pending.get("time", 0):
            continue
        if stamp != pending.get("time"):
            pending = bucket["pending"] = {"time": stamp, "size": size, "rows": {}}
        dirty = True
        if pending["size"] != size or str(slot) in pending["rows"]:
            pending["invalid"] = True
        if pending.get("invalid"):
            continue
        parts = identity(t)
        key = digest(*parts[: 1 if source == "service" else 4])
        value = digest(*parts)
        # Retain existing novelty rules for genuinely new items, never for seed or replay.
        if "rows" in bucket:
            t[flag] = key not in bucket["rows"] and bucket.get("approved", {}).get(key) != value
            t["inventory_growth_ratio"] = size / max(len(bucket["rows"]), 1)
        label = str(t.get(source + "_name") or "")[:128]
        pending["rows"][str(slot)] = [key, value, label]
        if len(pending["rows"]) != size:
            continue
        # A snapshot can contain several records for one logical item (for
        # example a scheduled task with multiple actions or triggers). The
        # pending slot check above already proves that every record arrived;
        # the bounded checkpoint is keyed by entity identity, so collapsing
        # duplicate identities must not prevent the snapshot from committing.
        current = {k: [v, name] for k, v, name in pending["rows"].values()}
        previous = bucket.get("rows")
        approved = bucket.get("approved", {})
        if previous is not None:
            for key in sorted(previous.keys() | current.keys()):
                old = previous.get(key)
                new = current.get(key)
                if old and new and old[0] == new[0]:
                    continue
                if new and approved.get(key) == new[0]:
                    continue
                action = "added" if not old else "removed" if not new else "modified"
                if source == "service" and action == "removed":
                    continue
                changes.append(
                    {
                        "source": source,
                        source + "_name": (new or old)[1],
                        "inventory_change": source + "_" + action,
                        "change_identity": digest(key, old, new),
                        "agent_id": agent_id,
                        "collected_at": t["collected_at"],
                        "__baseline_applied__": True,
                        "previous_digest": old[0] if old else None,
                        "current_digest": new[0] if new else None,
                    }
                )
        bucket.update(time=stamp, rows=current, revision=digest(stamp, sorted(current.items())))
        del bucket["pending"]
    return state, changes, dirty


def update_state(agent, records, boundaries):
    """Apply ``compute_state_update`` to an ORM agent (kept for API callers/tests)."""
    state, changes, dirty = compute_state_update(
        agent.id, agent.organization_id, agent.detection_state, records, boundaries
    )
    if dirty:
        from sqlalchemy.orm.attributes import flag_modified

        agent.detection_state = state
        flag_modified(agent, "detection_state")
    return changes
