"""Read-only, bounded CICIDS2017 flow adapter and source audit."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import re
from collections import Counter, OrderedDict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


_MAX_LINE = 65_536
_META = {"Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp", "Label"}
_COUNTERS = ("Flow Duration", "Total Fwd Packets", "Total Backward Packets",
             "Total Length of Fwd Packets", "Total Length of Bwd Packets")
_MISSING = {"", "nan", "na", "null"}
_INFINITE = {"infinity", "+infinity", "-infinity", "inf", "+inf", "-inf"}


def _read_line(stream, *, discard_oversized=False):
    raw = stream.readline(_MAX_LINE + 1)
    if len(raw) > _MAX_LINE:
        if not discard_oversized:
            raise ValueError("CSV physical line exceeds the resource bound")
        while raw and not raw.endswith(b"\n"):
            raw = stream.readline(_MAX_LINE + 1)
        return None
    return raw


def _cells(raw: bytes) -> list[str]:
    try:
        line = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        line = raw.decode("cp1252", errors="replace")
    return next(csv.reader((line,), strict=True))


def _index(header: list[str], required: set[str]) -> dict[str, int]:
    occurrences = {name: header.count(name) for name in required}
    if any(count != 1 for count in occurrences.values()):
        raise ValueError("missing or ambiguous required CICIDS columns")
    return {name: header.index(name) for name in required}


def _features_digest(row: list[str], index: int) -> bytes:
    return hashlib.sha256(json.dumps(row[:index] + row[index + 1:], ensure_ascii=True,
                                     separators=(",", ":")).encode("ascii")).digest()


def _integer(raw: str, limit: int = 2**53, *, decimal_counter: bool = False) -> int:
    token = raw.strip()
    match = re.fullmatch(r"([0-9]{1,16})(?:\.0{1,16})?" if decimal_counter else r"([0-9]{1,16})", token)
    if match is None:
        raise ValueError("unsupported integer representation")
    value = int(match[1])
    if not 0 <= value <= limit:
        raise ValueError("numeric field out of range")
    return value


def _local_time(raw: str) -> str:
    for pattern in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M"):
        try:
            return datetime.strptime(raw.strip(), pattern).isoformat()
        except ValueError:
            continue
    raise ValueError("unsupported source wall-clock timestamp")


@dataclass(frozen=True)
class FlowRead:
    row_number: int
    event: dict | None = None
    ground_truth: dict | None = None
    rejection: str | None = None


def stream_flows(path: Path, *, limit: int | None = None, duplicate_window: int = 8192):
    """Yield one result per scanned row, retaining labels outside the event."""
    if (limit is not None and (type(limit) is not int or not 0 <= limit <= 10_000_000)) or (
        type(duplicate_window) is not int or not 0 <= duplicate_window <= 65_536
    ):
        raise ValueError("invalid adapter limits")
    recent = OrderedDict()
    with path.open("rb") as stream:
        header = [name.strip() for name in _cells(_read_line(stream))]
        indexes = _index(header, _META | set(_COUNTERS))
        row_number = 1
        while limit is None or row_number - 1 < limit:
            raw = _read_line(stream, discard_oversized=True)
            if raw is None:
                row_number += 1
                yield FlowRead(row_number, rejection="OVERSIZED_PHYSICAL_ROW")
                continue
            if not raw:
                break
            row_number += 1
            try:
                row = _cells(raw)
                if len(row) != len(header):
                    raise ValueError("wrong column count")
                pick = row.__getitem__
                label = pick(indexes["Label"]).strip()
                source, destination = (str(ipaddress.ip_address(pick(indexes[key]).strip()))
                                       for key in ("Source IP", "Destination IP"))
                source_port, destination_port = (_integer(pick(indexes[key]), 65_535)
                                                 for key in ("Source Port", "Destination Port"))
                protocol = _integer(pick(indexes["Protocol"]), 255)
                raw_time = pick(indexes["Timestamp"]).strip()
                captured = _local_time(raw_time)
                duration, fwd, bwd, sent, received = (
                    _integer(pick(indexes[key]), decimal_counter=key in _COUNTERS[-2:]) for key in _COUNTERS
                )
                fingerprint = _features_digest(row, indexes["Label"])
                if fingerprint in recent:
                    recent.move_to_end(fingerprint)
                    yield FlowRead(row_number, rejection="DUPLICATE_IN_WINDOW")
                    continue
                if duplicate_window:
                    recent[fingerprint] = None
                    if len(recent) > duplicate_window:
                        recent.popitem(last=False)
                event_id = "cicids2017-" + fingerprint.hex()
                event = {"event_id": event_id, "source_ip": source, "target_ip": destination,
                         "source_provenance": "PUBLIC_DATASET", "source_ref": f"{path.name}:{row_number}",
                         "source_wall_time": captured, "source_time_raw": raw_time, "source_time_zone": None,
                         "flow_id": pick(indexes["Flow ID"]).strip(),
                         "telemetry": {"source_port": source_port, "destination_port": destination_port,
                                       "protocol": protocol, "flow_duration_ms": duration / 1000,
                                       "packet_count": fwd + bwd, "byte_count": sent + received}}
                truth = {"event_id": event_id, "label": label} if label else None
                yield FlowRead(row_number, event, truth)
            except (csv.Error, ValueError, OverflowError):
                yield FlowRead(row_number, rejection="MALFORMED_OR_UNSUPPORTED_ROW")


def profile_dataset(root: Path) -> dict:
    """Profile the extracted collections without loading entire files or writing them."""
    report = {"files": [], "archive_md5_verified": None, "potential_duplicate_method":
              "2^27-bit four-probe Bloom filter per collection; label excluded; possible false positives"}
    checksum = root / "GeneratedLabelledFlows.md5"
    expected = checksum.read_text(encoding="ascii").split()[0].lower() if checksum.is_file() else None
    filters = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(root)
        if path.suffix.lower() not in {".csv", ".zip", ".md5"}:
            continue
        entry = {"path": relative.as_posix(), "bytes": path.stat().st_size}
        with path.open("rb") as stream:
            if path.suffix.lower() != ".csv":
                entry["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
                if path.name == "GeneratedLabelledFlows.zip" and expected:
                    stream.seek(0)
                    observed = hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
                    entry["md5"] = observed
                    report["archive_md5_expected"] = expected
                    report["archive_md5_verified"] = observed == expected
            else:
                bits = filters.get(relative.parts[0])
                if bits is None:
                    bits = filters[relative.parts[0]] = bytearray(1 << 24)
                sha = hashlib.sha256()
                raw = _read_line(stream)
                sha.update(raw)
                header = [name.strip() for name in _cells(raw)]
                labels = Counter()
                stats = Counter()
                index = _index(header, {"Label"})["Label"]
                numeric = tuple(i for i, name in enumerate(header) if name not in {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Label"})
                while raw := _read_line(stream):
                    sha.update(raw)
                    stats["rows"] += 1
                    try:
                        row = _cells(raw)
                    except csv.Error:
                        stats["malformed_rows"] += 1
                        continue
                    if len(row) != len(header) or row[index].strip().lower() in {"", "label"}:
                        stats["malformed_rows"] += 1
                        continue
                    label = row[index].strip()
                    labels[label if len(labels) < 128 or label in labels else "OTHER_LABEL"] += 1
                    values = {row[i].strip().lower() for i in numeric}
                    stats["missing_rows"] += bool(values & _MISSING or "" in row)
                    stats["infinite_rows"] += bool(values & _INFINITE)
                    # Use the original record when the label occupies the final column.
                    body = raw.rsplit(b",", 1)[0] if index == len(header) - 1 else None
                    digest = hashlib.blake2b(body, digest_size=16).digest() if body is not None else _features_digest(row, index)
                    seen = True
                    for offset in (0, 4, 8, 12):
                        pos = int.from_bytes(digest[offset:offset + 4], "little") & ((1 << 27) - 1)
                        mask = 1 << (pos & 7)
                        seen = seen and bool(bits[pos >> 3] & mask)
                        bits[pos >> 3] |= mask
                    stats["potential_duplicate_rows"] += seen
                entry.update(sha256=sha.hexdigest(), columns=header, labels=dict(sorted(labels.items())),
                             **{name: stats[name] for name in ("rows", "malformed_rows", "missing_rows", "infinite_rows", "potential_duplicate_rows")})
        report["files"].append(entry)
    return report
