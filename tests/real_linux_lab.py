"""Opt-in OpenSSH, Nginx, collector, and Chromium check in private Linux namespaces."""

import argparse
import getpass
import http.client
import json
import os
import re
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep

from selenium import webdriver
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait

from browser_dashboard import collector, server

ROOT = Path(__file__).resolve().parents[1]
PEER = "127.0.0.1"
USER_AGENT = 'LogBridge "actual" \\ client'
SSH_ATTEMPT = re.compile(
    rb"^<\d+>([A-Z][a-z]+ +\d+ \d+:\d+:\d+) .*?: "
    rb"(Accepted|Failed) publickey for (\S+) from (\S+) port (\d+) ssh2"
)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind((PEER, 0))
        return probe.getsockname()[1]


@contextmanager
def _daemon(command: list[str], pidfile: Path):
    with subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    ) as daemon:
        try:
            deadline = monotonic() + 5
            while not pidfile.exists():
                if daemon.poll() is not None or monotonic() >= deadline:
                    raise RuntimeError(
                        f"Private {Path(command[0]).name} failed to start"
                    )
                sleep(0.025)
            yield
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()


@contextmanager
def _ssh_syslog(workspace: Path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sink:
        private_socket = workspace / "syslog.sock"
        syslog = Path("/dev/log").resolve(strict=True)
        if not stat.S_ISSOCK(syslog.stat().st_mode):
            raise RuntimeError("The private lab requires a /dev/log socket to cover")
        sink.bind(str(private_socket))
        subprocess.run(["mount", "--bind", private_socket, syslog], check=True)
        if not private_socket.samefile(syslog):
            raise RuntimeError("Private Syslog bind mount was not installed")
        sink.settimeout(0.1)
        stopped = Event()
        records = []

        def capture() -> None:
            while True:
                try:
                    payload = sink.recv(8192)
                except TimeoutError:
                    if stopped.is_set():
                        return
                else:
                    if len(records) < 512:
                        records.append(payload)

        reader = Thread(target=capture)
        reader.start()
        try:
            yield records
        finally:
            stopped.set()
            reader.join()


def _ssh_records(workspace: Path) -> list[bytes]:
    for key in ("host", "allowed", "denied"):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", workspace / key],
            check=True,
        )
    (workspace / "authorized_keys").write_bytes(
        (workspace / "allowed.pub").read_bytes()
    )
    port = _free_port()
    pid = workspace / "sshd.pid"
    config = workspace / "sshd_config"
    config.write_text(f"""Port {port}
ListenAddress {PEER}
HostKey {workspace}/host
PidFile {pid}
AuthorizedKeysFile {workspace}/authorized_keys
StrictModes no
UsePAM no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
DisableForwarding yes
PermitTTY no
ForceCommand /usr/bin/true
LogLevel VERBOSE
""")
    with (
        _ssh_syslog(workspace) as records,
        _daemon(["/usr/sbin/sshd", "-D", "-f", str(config)], pid),
    ):
        for key, expected in (("allowed", 0), ("denied", 255)):
            result = subprocess.run(
                [
                    "ssh",
                    "-F",
                    "/dev/null",
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    "IdentitiesOnly=yes",
                    "-o",
                    "IdentityAgent=none",
                    "-o",
                    "GlobalKnownHostsFile=/dev/null",
                    "-o",
                    f"UserKnownHostsFile={workspace}/known_hosts",
                    "-o",
                    "StrictHostKeyChecking=accept-new",
                    "-i",
                    workspace / key,
                    "-p",
                    str(port),
                    f"{getpass.getuser()}@{PEER}",
                    "true",
                ],
                capture_output=True,
                timeout=8,
                check=False,
            )
            assert result.returncode == expected, (
                f"SSH {key} attempt returned {result.returncode}"
            )
    assert len(records) < 512, "The private Syslog capture reached its limit"
    return records


def _nginx_records(workspace: Path) -> tuple[list[bytes], dict[str, tuple[int, int]]]:
    port = _free_port()
    pid = workspace / "nginx.pid"
    config = workspace / "nginx.conf"
    access = workspace / "nginx-access.log"
    config.write_text(f"""pid {pid};
error_log {workspace}/nginx-error.log notice;
events {{ worker_connections 16; }}
http {{
  access_log {access} combined;
  client_body_temp_path {workspace}/client;
  proxy_temp_path {workspace}/proxy;
  fastcgi_temp_path {workspace}/fastcgi;
  uwsgi_temp_path {workspace}/uwsgi;
  scgi_temp_path {workspace}/scgi;
  server {{ listen {PEER}:{port}; location /ok {{ return 200 "LogBridge test"; }} location /deny {{ return 403; }} }}
}}
""")
    responses = {}
    with _daemon(
        [
            "/usr/sbin/nginx",
            "-p",
            str(workspace),
            "-c",
            str(config),
            "-g",
            "daemon off;",
        ],
        pid,
    ):
        for target, expected in (("/ok?next=%2Fdashboard", 200), ("/deny", 403)):
            with closing(http.client.HTTPConnection(PEER, port, timeout=5)) as client:
                client.request("GET", target, headers={"User-Agent": USER_AGENT})
                reply = client.getresponse()
                assert reply.status == expected, target
                responses[target] = reply.status, len(reply.read())
    return access.read_bytes().splitlines(keepends=True), responses


@contextmanager
def _browser():
    options = webdriver.ChromeOptions()
    options.binary_location = "/usr/bin/chromium"
    for flag in (
        "--headless=new",
        "--disable-dev-shm-usage",
        "--disable-background-networking",
    ):
        options.add_argument(flag)
    with webdriver.Chrome(
        service=Service("/usr/bin/chromedriver"), options=options
    ) as browser:
        yield browser


def _read_events(database: Path, transport: str) -> list[tuple]:
    table = {"tcp": "tcp_event_provenance", "udp": "udp_event_provenance"}[transport]
    with closing(sqlite3.connect(database)) as connection:
        return connection.execute(f"""SELECT event_json, sha256, payload, sender_ip, sender_port, received_at, session_id
            FROM events JOIN {table} USING(event_id)
            JOIN collection_event_sessions USING(event_id) ORDER BY events.rowid""").fetchall()


def _verify_events(
    database: Path,
    transport: str,
    sender_port: int,
    ssh_records: list[bytes],
    nginx_records: list[bytes],
    responses: dict[str, tuple[int, int]],
) -> None:
    expected_ssh = {
        record: match.groups()
        for record in ssh_records
        if (match := SSH_ATTEMPT.match(record))
    }
    assert {groups[1] for groups in expected_ssh.values()} == {b"Accepted", b"Failed"}
    expected_nginx = set(nginx_records)
    persisted = _read_events(database, transport)
    assert {row[2] for row in persisted} == expected_ssh.keys() | expected_nginx
    assert len(persisted) == len(expected_ssh) + len(expected_nginx) == 4
    for event_json, digest, payload, peer, port, received, session_id in persisted:
        assert sha256(event_json.encode()).hexdigest() == digest
        event = json.loads(event_json)
        assert event["raw_log"].encode() == payload
        assert (peer, port) == (PEER, sender_port) and session_id
        assert datetime.fromisoformat(received).utcoffset() == UTC.utcoffset(None)
        assert event["source_ip"] == PEER
        if payload in expected_ssh:
            timestamp, result, username, source, source_port = expected_ssh[payload]
            assert (
                event["parser_id"] == "ssh" and event["username"] == username.decode()
            )
            assert event["source_ip"] == source.decode() and event[
                "source_port"
            ] == int(source_port)
            assert event["auth_method"] == "publickey"
            assert event["outcome"] == (
                "success" if result == b"Accepted" else "failure"
            )
            assert (
                event["original_timestamp"] == timestamp.decode()
                and event["normalized_timestamp"] is None
            )
        else:
            assert event["parser_id"] == "nginx" and event["http_method"] == "GET"
            assert event["http_version"] == "1.1"
            target = event["request_target"]
            assert (event["http_status"], event["response_body_bytes"]) == responses[
                target
            ]
            assert f'"GET {target} HTTP/1.1"'.encode() in payload
            assert event["user_agent"] == r"LogBridge \x22actual\x22 \x5C client"
            timestamp = datetime.strptime(
                event["original_timestamp"], "%d/%b/%Y:%H:%M:%S %z"
            )
            assert (
                event["normalized_timestamp"] == timestamp.astimezone(UTC).isoformat()
            )


def _lab(
    workspace: Path, cli: Path, original_mount: str, original_network: str
) -> None:
    if os.geteuid() == 0 or any(
        (
            os.getpid() != 1,
            os.readlink("/proc/self/ns/mnt") == original_mount,
            os.readlink("/proc/self/ns/net") == original_network,
            {name for _, name in socket.if_nameindex()} != {"lo"},
        )
    ):
        raise RuntimeError(
            "Lab requires a non-root user and private mount and loopback-only network namespaces"
        )
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    database = workspace / "events.sqlite3"
    database.touch()
    with (
        server(cli, database) as origin,
        collector(cli, database, "udp") as (udp_process, udp),
        collector(cli, database, "tcp") as (tcp_process, tcp),
        _browser() as browser,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagrams,
        socket.create_connection(tcp, timeout=5) as stream,
    ):
        browser.get(origin + "/#sources")
        wait = WebDriverWait(browser, 12)

        def counter(name: str, expected: int) -> None:
            wait.until(
                lambda ui: (
                    ui.find_element(By.CSS_SELECTOR, f'[data-counter="{name}"]').text
                    == str(expected)
                )
            )

        counter("accepted", 0)
        ssh = _ssh_records(workspace)
        nginx, responses = _nginx_records(workspace)
        datagrams.bind((PEER, 0))
        for payload in ssh + nginx:
            assert datagrams.sendto(payload, udp) == len(payload)
            stream.sendall(str(len(payload)).encode("ascii") + b" " + payload)
        sent = len(ssh) + len(nginx)
        counter("accepted", 8)
        counter("received", sent * 2)
        counter("rejected", (sent - 4) * 2)
        counter("active_tcp_connections", 1)
        _verify_events(
            database, "udp", datagrams.getsockname()[1], ssh, nginx, responses
        )
        _verify_events(database, "tcp", stream.getsockname()[1], ssh, nginx, responses)
        peer_link = '[data-transport="tcp"] .source-event-link'
        wait.until(
            lambda ui: ui.find_element(By.CSS_SELECTOR, peer_link).is_displayed()
        )
        browser.find_element(By.CSS_SELECTOR, peer_link).click()
        wait.until(
            lambda ui: (
                "1–4 of 4" in ui.find_element(By.CSS_SELECTOR, ".pagination").text
            )
        )
        browser.find_element(By.CSS_SELECTOR, ".event-table tbody button").click()
        wait.until(
            lambda ui: (
                "Transport provenance" in ui.find_element(By.ID, "inspector").text
            )
        )
        browser.find_element(
            By.CSS_SELECTOR, "#inspector .inspector-section:nth-child(2) button"
        ).click()
        wait.until(
            lambda ui: (
                "Verified"
                in ui.find_element(By.CSS_SELECTOR, ".verification-result").text
            )
        )
        for name, process in (("udp", udp_process), ("tcp", tcp_process)):
            process.send_signal(signal.SIGINT)
            _, summary = process.communicate(timeout=5)
            expected = f"received={sent} accepted=4 rejected={sent - 4} dropped=0"
            assert process.returncode == 0 and expected in summary, name
            print(f"{name.upper()}: {expected}")
        browser.get(origin + "/#sources")
        wait.until(
            lambda ui: (
                len(
                    ui.find_elements(By.CSS_SELECTOR, '[data-session-status="stopped"]')
                )
                == 2
            )
        )
        counter("active_tcp_connections", 0)
        print(
            "Both transports recognized all 4 supported records: 2 OpenSSH attempts and 2 Nginx responses."
        )
        print(
            "Verified 8 exact payloads, digests, session links and observed peers. Live Sources and inspector passed."
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", type=Path, default=ROOT / ".venv/bin/logbridge")
    parser.add_argument("--private-lab", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--original-mount", help=argparse.SUPPRESS)
    parser.add_argument("--original-network", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.private_lab is not None:
        if not args.original_mount or not args.original_network:
            parser.error("Launch the lab through its outer namespace wrapper")
        _lab(args.private_lab, args.cli, args.original_mount, args.original_network)
        return
    if os.geteuid() == 0:
        parser.error("Run the lab as a regular user with rootless user namespaces")
    with TemporaryDirectory(prefix="logbridge-linux-lab-") as directory:
        subprocess.run(
            [
                "unshare",
                "--map-current-user",
                "--keep-caps",
                "--net",
                "--mount",
                "--pid",
                "--fork",
                "--kill-child",
                "--mount-proc",
                "--propagation",
                "private",
                sys.executable,
                "-u",
                str(Path(__file__).resolve()),
                "--cli",
                str(args.cli.absolute()),
                "--private-lab",
                directory,
                "--original-mount",
                os.readlink("/proc/self/ns/mnt"),
                "--original-network",
                os.readlink("/proc/self/ns/net"),
            ],
            check=True,
            timeout=90,
        )


if __name__ == "__main__":
    main()
