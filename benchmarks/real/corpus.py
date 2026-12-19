"""Fixed source cohorts and reference annotations independent of LogBridge."""

import csv
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from heapq import nsmallest
from ipaddress import ip_address
from pathlib import Path
from zipfile import ZipFile

HUB = ("Apache", "HDFS", "Hadoop", "Linux", "OpenSSH", "Zookeeper")
FIREWALL = "UCI"
FLOW = "IoT23"
WEB = "Elastic"
SHOP = "Shop"
FW_KEYS = (
    "Source_Port",
    "Destination_Port",
    "NAT_Source_Port",
    "NAT_Destination_Port",
    "Action",
    "Bytes",
    "Bytes_Sent",
    "Bytes_Received",
    "Packets",
    "Elapsed_Time_sec",
    "pkts_sent",
    "pkts_received",
)
FLOW_KEYS = ("ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto")


@dataclass(frozen=True)
class Record:
    raw: str
    label: str
    cluster: str
    expected: str | None = None
    fields: dict | None = None
    incomplete: bool = False


def digest(value: str) -> str:
    return sha256(value.encode()).hexdigest()


def hub(root: Path, name: str) -> list[Record]:
    """The publisher supplies template IDs and SSH message bodies by line ID."""
    path = root / f"{name}_2k.log"
    records = []
    with (
        path.open(newline="") as raw,
        Path(str(path) + "_structured.csv").open(newline="") as structured,
    ):
        for index, (line, row) in enumerate(
            zip(raw, csv.DictReader(structured), strict=True), 1
        ):
            if index != int(row["LineId"]) or row["Content"] not in line:
                raise ValueError("Template annotation alignment failed")
            label = row["EventId"]
            cluster = re.sub(r"\d+", "N", row["EventTemplate"].casefold())
            if name != "OpenSSH" or label not in {"E1", "E9", "E10"}:
                records.append(Record(line, label, cluster))
                continue
            words = row["Content"].split()
            if words[-5] != "from" or words[-3] != "port" or words[-1] != "ssh2":
                raise ValueError("Unexpected authentication annotation")
            fields = dict(
                username=words[-6],
                auth_method="password",
                source_ip=str(ip_address(words[-4])),
                source_port=int(words[-2]),
                invalid_user=True if label == "E10" else None,
                outcome="success" if label == "E1" else "failure",
                destination_port=None,
                original_timestamp=f"{row['Date']} {int(row['Day']):2d} {row['Time']}",
                normalized_timestamp=None,
            )
            records.append(Record(line, label, cluster, "ssh", fields))
    return records


def apache(line: str) -> Record:
    """Split the three quoted fields and independently read the CLF date via strptime."""
    parts = line.rstrip("\r\n").split('"')
    if len(parts) != 7:
        return Record(line, "incomplete", "incomplete", incomplete=True)
    start, request, counts, referer, _, agent, _ = parts
    prefix, stamp = start.strip().split("[", 1)
    client, _, user = prefix.split()
    stamp = stamp.removesuffix("]")
    status, size = counts.split()
    try:
        address = str(ip_address(client))
    except ValueError:
        address = None
    fields = dict(
        source_ip=address,
        username=None if user == "-" else user,
        original_timestamp=stamp,
        normalized_timestamp=datetime.strptime(stamp, "%d/%b/%Y:%H:%M:%S %z")
        .astimezone(UTC)
        .isoformat(),
        http_status=int(status),
        response_body_bytes=None if size == "-" else int(size),
        referer=None if referer == "-" else referer,
        user_agent=None if agent == "-" else agent,
    )
    if address is None and client != "-":
        fields["unmapped_fields"] = {"source_ip": [client]}
    pieces = request.split()
    if len(pieces) == 3 and pieces[-1].startswith("HTTP/"):
        fields.update(
            http_method=pieces[0], request_target=pieces[1], http_version=pieces[2][5:]
        )
    return Record(
        line, "combined", "combined", "nginx", fields, incomplete=len(pieces) != 3
    )


def load(root: Path) -> dict[str, list[Record]]:
    """Use all small sources and a fixed hash sample of distinct firewall observations."""
    result = {name: hub(root, name) for name in HUB}
    with (root / "apache_combined").open(newline="") as lines:
        result[WEB] = [apache(line) for line in lines]
    with (root / "shop.txt").open(encoding="utf-8", newline="") as lines:
        result[SHOP] = [apache(line) for line in nsmallest(4096, lines, key=digest)]
    with ZipFile(root / "firewall.zip") as archive:
        with archive.open("log2.csv") as stream:
            header, *rows = (
                stream.read(3_000_000).decode("ascii").splitlines(keepends=True)
            )
    if len(rows) != 65532 or not header.startswith("Source Port,Destination Port,"):
        raise ValueError("Unexpected UCI schema")
    result[FIREWALL] = [
        Record(line, "ports", line.split(",")[1])
        for line in sorted(set(rows), key=digest)[:4096]
    ]
    with (root / "zeek.tsv").open(newline="") as lines:
        flows = []
        for line in lines:
            if line.startswith("#"):
                continue
            cols = line.split("\t")
            flows.append(Record(line, "conn", "|".join(sorted([cols[2], cols[4]]))))
    result[FLOW] = flows
    return result


def split(name: str, rows: list[Record]) -> tuple[list[Record], list[Record], int]:
    """Reserve whole templates, destination services or unordered host pairs."""
    discovery = []
    held = []
    for row in rows:
        if (
            name in (WEB, SHOP)
            or row.expected
            or int(digest("stage7a/" + name + "/" + row.cluster)[0], 16) >= 8
        ):
            held.append(row)
        else:
            discovery.append(row)

    # Quarantine cross-template body copies and scans differing only in service ports.
    def related(row: Record) -> str:
        if name == FIREWALL:
            cols = row.raw.split(",")
            return ",".join([cols[0], cols[2], *cols[4:]]).strip()
        return " ".join(row.raw.split())

    blocked = {related(r) for r in discovery}
    clean = [r for r in held if related(r) not in blocked]
    if {r.cluster for r in discovery} & {r.cluster for r in clean}:
        raise ValueError("Related records cross the partition")
    return discovery, clean, len(held) - len(clean)


def named(name: str, row: Record) -> str:
    """An explicitly adapted control, never counted as a native observation."""
    keys = FW_KEYS if name == FIREWALL else FLOW_KEYS
    values = row.raw.rstrip("\r\n").split("," if name == FIREWALL else "\t")[
        : len(keys)
    ]
    return (
        " ".join(f"{key}={value}" for key, value in zip(keys, values, strict=True))
        + "\n"
    )
