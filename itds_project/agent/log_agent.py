"""
Real-time host log agent for ITDS.

Default mode reads native Windows Security log events and sends normalized
records to the ITDS backend. A file-replay mode remains available for demos.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import pandas as pd
import requests


WINDOWS_EVENT_IDS = (4624, 4625, 4634, 4672, 4660, 4663, 5140, 5145)
FILE_EVENT_IDS = {4660, 4663, 5140, 5145}
FILE_READ_MASKS = (0x1, 0x20, 0x80, 0x20000)
FILE_WRITE_MASKS = (0x2, 0x4, 0x10, 0x100, 0x40000, 0x80000)
FILE_DELETE_MASKS = (0x40, 0x10000)
IGNORED_USERS = {
    "",
    "-",
    "anonymous logon",
    "defaultaccount",
    "local service",
    "network service",
    "system",
    "window manager",
}


def now_utc_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def load_records(path: Path) -> List[Dict[str, Any]]:
    if path.suffix.lower() == ".csv":
        return pd.read_csv(path).fillna("").to_dict(orient="records")
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if isinstance(payload, dict) and "logs" in payload:
        payload = payload["logs"]
    if isinstance(payload, dict):
        payload = [payload]
    return list(payload)


def load_state(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {"offset": 0, "last_record_id": 0}
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def save_state(path: Path, state: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(state, handle, indent=2)


def safe_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, str):
            return int(value.strip(), 0)
        return int(value)
    except Exception:
        return default


def normalize_username(value: Any) -> str:
    username = str(value or "").strip()
    if "\\" in username:
        username = username.split("\\")[-1]
    if "/" in username:
        username = username.split("/")[-1]
    if "@" in username:
        username = username.split("@")[0]
    return username.strip().lower()


def is_human_username(username: str) -> bool:
    candidate = normalize_username(username)
    if candidate in IGNORED_USERS:
        return False
    if candidate.endswith("$"):
        return False
    if candidate.startswith("dwm-") or candidate.startswith("umfd-"):
        return False
    return bool(candidate)


def detect_host_username() -> str:
    candidates = [
        os.getenv("ITDS_HOST_USERNAME", ""),
        os.getenv("USERNAME", ""),
        os.getenv("USER", ""),
    ]
    try:
        candidates.append(getpass.getuser())
    except Exception:
        pass
    for candidate in candidates:
        normalized = normalize_username(candidate)
        if normalized:
            return normalized
    return "host-user"


def detect_device_id() -> str:
    return (os.getenv("COMPUTERNAME") or socket.gethostname() or "HOST-DEVICE").strip()


def detect_source_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return ""


def normalize_ip(value: Any) -> str:
    ip_address = str(value or "").strip()
    if ip_address in {"", "-", "::1", "127.0.0.1", "LOCAL", "localhost"}:
        return ""
    return ip_address


def normalize_resource_path(value: Any) -> str:
    resource = str(value or "").strip()
    if not resource:
        return ""
    if resource.startswith("\\\\?\\"):
        resource = resource[4:]
    return resource.rstrip("\\/")


def extract_user(event_data: Dict[str, Any], username_override: str = "") -> str:
    if username_override:
        return normalize_username(username_override)
    return normalize_username(
        event_data.get("TargetUserName")
        or event_data.get("SubjectUserName")
        or event_data.get("AccountName")
        or ""
    )


def extract_resource(event_id: int, event_data: Dict[str, Any], fallback: Any = None) -> str:
    if event_id == 5145:
        share_local = normalize_resource_path(event_data.get("ShareLocalPath"))
        relative = str(event_data.get("RelativeTargetName") or "").strip().lstrip("\\/")
        if share_local and relative:
            return normalize_resource_path(os.path.join(share_local, relative))
        share_name = str(event_data.get("ShareName") or "").strip()
        if share_name and relative:
            return normalize_resource_path(share_name.rstrip("\\") + "\\" + relative)
        return normalize_resource_path(share_name or fallback)
    if event_id == 5140:
        return normalize_resource_path(event_data.get("ShareLocalPath") or event_data.get("ShareName") or fallback)
    return normalize_resource_path(event_data.get("ObjectName") or fallback)


def action_for_event(event_id: int, event_data: Dict[str, Any]) -> str:
    if event_id == 4624:
        return "login"
    if event_id == 4625:
        return "failed_login"
    if event_id == 4634:
        return "logout"
    if event_id == 4672:
        return "privilege_escalation"
    if event_id == 4660:
        return "file_delete"
    if event_id == 5140:
        return "share_access"

    access_mask = safe_int(event_data.get("AccessMask"), 0)
    if event_id in {4663, 5145}:
        if any(access_mask & mask for mask in FILE_DELETE_MASKS):
            return "file_delete"
        if any(access_mask & mask for mask in FILE_WRITE_MASKS):
            return "file_write"
        if any(access_mask & mask for mask in FILE_READ_MASKS):
            return "file_read"
        return "file_access"
    return "system_event"


def status_for_event(event_id: int, action: str) -> str:
    if event_id == 4625:
        return "failure"
    if action == "failed_login":
        return "failure"
    return "success"


def event_type_for_event(event_id: int) -> str:
    return "authentication" if event_id in {4624, 4625, 4634, 4672} else "application_access"


def resource_is_monitored(resource: str, monitored_paths: Iterable[str]) -> bool:
    normalized = normalize_resource_path(resource).lower()
    monitored = [normalize_resource_path(path).lower() for path in monitored_paths if str(path or "").strip()]
    if not monitored or not normalized:
        return True
    return any(normalized.startswith(item) for item in monitored)


def build_file_context(username_override: str, role: str, device_id: str, source_ip: str) -> Dict[str, str]:
    username = normalize_username(username_override) or detect_host_username()
    return {
        "user_id": f"host-{username}",
        "username": username,
        "role": (role or "employee").strip().lower() or "employee",
        "device_id": device_id.strip() or detect_device_id(),
        "source_ip": source_ip.strip() or detect_source_ip(),
    }


def enrich_file_record(record: Dict[str, Any], context: Dict[str, str], preserve_user_fields: bool) -> Dict[str, Any]:
    payload = dict(record)
    if preserve_user_fields:
        payload.setdefault("username", context["username"])
        payload.setdefault("user_id", context["user_id"])
        payload.setdefault("role", context["role"])
        payload.setdefault("device_id", context["device_id"])
        payload.setdefault("source_ip", context["source_ip"])
        payload.setdefault("location", "")
        payload.setdefault("timestamp", now_utc_iso())
        return payload

    payload["username"] = context["username"]
    payload["user_id"] = context["user_id"]
    payload["role"] = context["role"]
    payload["device_id"] = context["device_id"]
    payload["source_ip"] = context["source_ip"]
    payload["location"] = ""
    payload.setdefault("timestamp", now_utc_iso())
    return payload


def post_logs(backend_url: str, api_key: str, logs: List[Dict[str, Any]], timeout: int = 20) -> Dict[str, Any]:
    response = requests.post(
        backend_url.rstrip("/") + "/api/logs/ingest",
        json={"logs": logs},
        headers={"X-Agent-Key": api_key},
        timeout=timeout,
    )
    response.raise_for_status()
    return response.json()


def stream_file_logs(
    source_file: Path,
    backend_url: str,
    api_key: str,
    interval: int,
    batch_size: int,
    state_file: Path,
    username_override: str = "",
    role: str = "employee",
    device_id: str = "",
    source_ip: str = "",
    preserve_user_fields: bool = False,
) -> None:
    state = load_state(state_file)
    print(f"File mode monitoring: {source_file}")

    while True:
        context = build_file_context(username_override, role, device_id, source_ip)
        print(f"Mapped host user: {context['username']}")
        print(f"Device ID: {context['device_id']}")
        print(f"Source IP: {context['source_ip'] or 'unknown'}")

        try:
            records = load_records(source_file)
        except Exception as error:
            print(f"Failed to read source file: {error}")
            time.sleep(interval)
            continue

        offset = int(state.get("offset", 0))
        if offset > len(records):
            offset = 0
            state["offset"] = 0
            save_state(state_file, state)

        if offset < len(records):
            batch = [
                enrich_file_record(record, context, preserve_user_fields)
                for record in records[offset: offset + batch_size]
            ]
            try:
                payload = post_logs(backend_url, api_key, batch)
                offset += len(batch)
                state["offset"] = offset
                save_state(state_file, state)
                print(
                    f"Sent {len(batch)} file record(s) for {context['username']}. "
                    f"Offset: {offset}. Alerts: {payload.get('alerts_created', 0)}"
                )
            except Exception as error:
                print(f"Failed to send file logs: {error}")

        time.sleep(interval)


def get_latest_security_record_id() -> int:
    script = """
try {
    $event = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop
    if ($event) { [int64]$event.RecordId }
} catch {
    Write-Error $_.Exception.Message
    exit 1
}
"""
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
            capture_output=True,
            text=True,
            timeout=20,
        )
    except Exception:
        return 0
    if result.returncode != 0:
        message = (result.stderr or "").strip()
        if message:
            raise RuntimeError(message)
        return 0
    return safe_int((result.stdout or "").strip(), 0)


def collect_windows_events(last_record_id: int, lookback_hours: int, event_ids: Iterable[int]) -> List[Dict[str, Any]]:
    event_id_list = ",".join(str(event_id) for event_id in event_ids)
    script = f"""
$startRecord = {int(last_record_id)}
$lookbackHours = {int(lookback_hours)}
$eventIds = @({event_id_list})
try {{
    $events = Get-WinEvent -FilterHashtable @{{LogName='Security'; ID=$eventIds; StartTime=(Get-Date).AddHours(-$lookbackHours)}} -ErrorAction Stop |
        Where-Object {{ $_.RecordId -gt $startRecord }} |
        Sort-Object RecordId
    $objects = foreach ($event in $events) {{
        $xml = [xml]$event.ToXml()
        $eventData = @{{}}
        foreach ($node in $xml.Event.EventData.Data) {{
            if ($node.Name) {{
                $eventData[$node.Name] = [string]$node.'#text'
            }}
        }}

        [PSCustomObject]@{{
            timestamp = $event.TimeCreated.ToUniversalTime().ToString('o')
            event_id = [int]$event.Id
            record_id = [int64]$event.RecordId
            device = [string]$event.MachineName
            event_data = $eventData
        }}
    }}
    if ($objects) {{
        $objects | ConvertTo-Json -Depth 8 -Compress
    }}
}} catch {{
    Write-Error $_.Exception.Message
    exit 1
}}
"""
    result = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or "Could not read Windows Security log").strip())

    stdout = (result.stdout or "").strip()
    if not stdout:
        return []

    payload = json.loads(stdout)
    return payload if isinstance(payload, list) else [payload]


def normalize_windows_event(
    item: Dict[str, Any],
    role: str,
    monitored_paths: Iterable[str],
    username_override: str = "",
) -> Optional[Dict[str, Any]]:
    event_id = safe_int(item.get("event_id"), 0)
    event_data = item.get("event_data") or {}
    username = extract_user(event_data, username_override=username_override)
    if not is_human_username(username):
        return None

    source_ip = normalize_ip(event_data.get("IpAddress") or event_data.get("ClientAddress"))
    device_id = str(item.get("device") or detect_device_id()).strip() or detect_device_id()
    action = action_for_event(event_id, event_data)
    file_accessed = extract_resource(event_id, event_data)

    if event_id in FILE_EVENT_IDS and not resource_is_monitored(file_accessed, monitored_paths):
        return None

    normalized = {
        "user_id": f"host-{username}",
        "username": username,
        "role": (role or "employee").strip().lower() or "employee",
        "timestamp": str(item.get("timestamp") or now_utc_iso()),
        "event_type": event_type_for_event(event_id),
        "source_ip": source_ip,
        "device_id": device_id,
        "location": "",
        "status": status_for_event(event_id, action),
        "file_accessed": file_accessed,
        "download_size": 0.0,
        "action": action,
    }
    return {
        "record_id": safe_int(item.get("record_id"), 0),
        "log": normalized,
    }


def stream_windows_logs(
    backend_url: str,
    api_key: str,
    interval: int,
    batch_size: int,
    state_file: Path,
    role: str = "employee",
    lookback_hours: int = 2,
    start_at_current_record: bool = True,
    monitored_paths: Optional[List[str]] = None,
    username_override: str = "",
) -> None:
    state = load_state(state_file)
    monitored_paths = monitored_paths or []

    if start_at_current_record and safe_int(state.get("last_record_id"), 0) <= 0:
        tail_record_id = get_latest_security_record_id()
        if tail_record_id > 0:
            state["last_record_id"] = tail_record_id
            save_state(state_file, state)
            print(f"Initialized Windows Security cursor at record {tail_record_id}")

    print("Windows mode monitoring: Security log")
    print(f"Monitored paths: {monitored_paths if monitored_paths else 'ALL AUDITED PATHS'}")

    while True:
        try:
            fresh_items = collect_windows_events(
                last_record_id=safe_int(state.get("last_record_id"), 0),
                lookback_hours=lookback_hours,
                event_ids=WINDOWS_EVENT_IDS,
            )
            normalized_items = []
            for item in fresh_items:
                normalized = normalize_windows_event(
                    item=item,
                    role=role,
                    monitored_paths=monitored_paths,
                    username_override=username_override,
                )
                if normalized:
                    normalized_items.append(normalized)

            if not normalized_items:
                time.sleep(interval)
                continue

            normalized_items.sort(key=lambda row: safe_int(row.get("record_id"), 0))
            for index in range(0, len(normalized_items), batch_size):
                batch_items = normalized_items[index: index + batch_size]
                payload_logs = [item["log"] for item in batch_items]
                payload = post_logs(backend_url, api_key, payload_logs)
                state["last_record_id"] = max(
                    safe_int(state.get("last_record_id"), 0),
                    max(safe_int(item.get("record_id"), 0) for item in batch_items),
                )
                save_state(state_file, state)
                usernames = sorted({item["log"]["username"] for item in batch_items})
                print(
                    f"Sent {len(batch_items)} Windows event(s) for {', '.join(usernames)}. "
                    f"Last record: {state['last_record_id']}. Alerts: {payload.get('alerts_created', 0)}"
                )
        except Exception as error:
            print(f"Failed to collect or send Windows events: {error}")

        time.sleep(interval)


def main() -> int:
    parser = argparse.ArgumentParser(description="ITDS host log agent")
    parser.add_argument("--mode", choices=("windows", "file"), default="windows")
    parser.add_argument("--file", default="../sample_logs/real_time_logs.json")
    parser.add_argument("--backend", default="http://127.0.0.1:8050")
    parser.add_argument("--api-key", default=os.getenv("ITDS_AGENT_API_KEY", ""))
    parser.add_argument("--interval", type=int, default=5)
    parser.add_argument("--batch-size", type=int, default=20)
    parser.add_argument("--state-file", default="agent_state.json")
    parser.add_argument("--role", default="employee")
    parser.add_argument("--username-override", default="")
    parser.add_argument("--device-id", default="")
    parser.add_argument("--source-ip", default="")
    parser.add_argument("--preserve-user-fields", action="store_true")
    parser.add_argument("--lookback-hours", type=int, default=2)
    parser.add_argument("--start-at-current-record", action="store_true", default=False)
    parser.add_argument("--monitored-path", action="append", default=[])
    args = parser.parse_args()

    if not args.api_key:
        raise SystemExit("Provide --api-key or set the ITDS_AGENT_API_KEY environment variable.")

    state_file = Path(args.state_file).resolve()
    os.makedirs(state_file.parent, exist_ok=True)

    if args.mode == "file":
        source_file = Path(args.file).resolve()
        stream_file_logs(
            source_file=source_file,
            backend_url=args.backend,
            api_key=args.api_key,
            interval=max(1, args.interval),
            batch_size=max(1, args.batch_size),
            state_file=state_file,
            username_override=args.username_override,
            role=args.role,
            device_id=args.device_id,
            source_ip=args.source_ip,
            preserve_user_fields=args.preserve_user_fields,
        )
        return 0

    stream_windows_logs(
        backend_url=args.backend,
        api_key=args.api_key,
        interval=max(5, args.interval),
        batch_size=max(1, args.batch_size),
        state_file=state_file,
        role=args.role,
        lookback_hours=max(1, args.lookback_hours),
        start_at_current_record=args.start_at_current_record,
        monitored_paths=args.monitored_path,
        username_override=args.username_override,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
