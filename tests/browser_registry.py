"""Exercise approval and version review across real loopback server restarts."""

import json
import socket
import subprocess
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import Select

from browser_generation import studio_controls
from browser_reprocessing import check_reprocessing


def check_registry(driver, server, collector, cli: Path, temp: Path, shots: Path):
    """Register synthetic versions through the UI and check exact bytes independently."""
    fixture = (
        Path(__file__).resolve().parents[1] / "datasets/samples/advanced-discovery.txt"
    )
    db = temp / "registry.sqlite3"
    downloads = temp / "registered"
    downloads.mkdir()
    driver.execute_cdp_cmd(
        "Browser.setDownloadBehavior",
        {"behavior": "allow", "downloadPath": str(downloads)},
    )
    wait, find, click, resize, capture = studio_controls(driver, shots, "registry")

    def command(*args, code=0):
        run = subprocess.run([cli, *args], capture_output=True)
        assert run.returncode == code, run.stderr
        return run.stdout

    assert not command(
        "parse", fixture, "--db", db, "--parser", "auto", "--retain-unknown", code=1
    )
    resize(1440, 960)

    def approve(origin, version, duplicate=False):
        driver.get(origin + "/#studio")
        find("main tr", "SPT").find_element(By.TAG_NAME, "a").click()
        click("Suggested mappings")
        click("Edit mappings")
        click("Accept all compatible")
        find(".mapping-feedback", "Mappings valid for the observed types")
        find("main button", "Generate parser").send_keys(Keys.ENTER)
        for field, value in {
            "parser_id": "lab-firewall",
            "name": "Lab firewall" if version == "1.0.0" else "Lab perimeter firewall",
            "version": version,
            "category": "network",
            "event_type": "firewall" if version == "1.0.0" else "perimeter",
            "source_type": "lab",
        }.items():
            find(f'.draft-form [name="{field}"]').send_keys(value)
        for field in ("confirm_metadata", "confirm_detection"):
            find(f'.draft-form [name="{field}"]').click()
        click("Generate definition")
        payload = find(".draft-json pre").get_attribute("textContent").encode()
        click("Test samples")
        find(".draft-results", "Sample tests passed")
        find(".draft-results", "Swapped source and destination IPs can pass")
        click("Review and register")
        panel = find(".registry-review", "0 potential false positives")
        assert (
            sha256(payload).hexdigest() in panel.text and "192.0.2." not in panel.text
        )
        assert "Verify field roles against the source specification" in panel.text
        assert not driver.execute_script("return arguments[0].checkValidity()", panel)
        find(".registry-review textarea").send_keys(
            "Synthetic firewall reviewed. <img> is plain text."
        )
        find('input[name="acknowledge_semantic_risk"]').click()
        find('input[name="approved"]').click()
        if version == "1.0.0" and not duplicate:
            capture("approval")
        click("Approve and register")
        if duplicate:
            find(".draft-status", "Choose a new version")
            capture("validation-failure")
        else:
            find("main h2", "Parser registered")
            find("main", "Approved · Registered · Inactive")
            if version == "1.0.0":
                capture("registration")
            find("main a", "View registered parsers").click()
            find(".registry tr", version)
        return payload

    with server(cli, db) as origin:
        first = approve(origin, "1.0.0")
    with server(cli, db) as origin:
        driver.get(origin + "/#parsers")
        find(".registry tr", "1.0.0")
        click("Inspect")
        find(".registry", "Synthetic firewall reviewed. <img>")
        assert not driver.find_elements(By.CSS_SELECTOR, ".registry img")
        click("Verify integrity")
        find(".registry-result", "SHA-256 verified")
        capture("inspection")
        find(".registry a", "Download JSON").click()
        exported = downloads / "lab-firewall-1.0.0.json"
        wait.until(lambda _: exported.exists() and exported.stat().st_size)
        assert exported.read_bytes() == first
        command("parser", "validate", exported)
        second = approve(origin, "1.1.0")
        assert second != first
        click("Inspect")
        click("Compare versions")
        find(".registry tr", "1.0.0").find_element(By.TAG_NAME, "button").click()
        find('table[aria-label="Version comparison"]', "Lab perimeter firewall")
        capture("comparison")
        approve(origin, "1.1.0", duplicate=True)
    versions = json.loads(command("registry", "list", "--db", db))
    assert versions["total"] == 2 and all(not r["active"] for r in versions["parsers"])
    for version, raw in (("1.0.0", first), ("1.1.0", second)):
        check = json.loads(
            command("registry", "verify", "lab-firewall", version, "--db", db)
        )
        assert (
            check["verified"] and check["definition_sha256"] == sha256(raw).hexdigest()
        )
        print("Verified inactive firewall", version, check["definition_sha256"])
    assert not command("parse", fixture, "--db", db, "--parser", "auto", code=1)

    wait, find, click, resize, capture = studio_controls(driver, shots, "activation")
    synthetic = temp / "lab-firewall.txt"
    synthetic.write_bytes(fixture.read_bytes().splitlines()[0] + b"\n")
    args = ["--db", db]

    def inspect(version):
        find(".registry tbody tr", version).find_element(By.TAG_NAME, "button").click()
        find(".registry .panel-heading", "lab-firewall · " + version)

    def confirm(label, revision, shot=None):
        click(label)
        find("dialog[open]", "Saved events stay unchanged")
        if shot:
            capture(shot)
        find("dialog button", "Confirm").click()
        find(".registry-result", "Saved revision " + str(revision))

    def get(path):
        with urlopen(origin + "/api/v1/" + path, timeout=4) as response:
            return json.load(response)

    def demonstrate(revision, version, kind):
        wait.until(
            lambda _: all(
                s["registry_revision"] == revision and not s["registry_error"]
                for s in get("collections/sessions")["sessions"]
            )
        )
        event = json.loads(command("parse", synthetic, "--parser", "auto", *args))
        assert event["parser_version"] == version and event["event_type"] == kind
        assert event["registry_revision"] == revision
        payload = synthetic.read_bytes()
        sender.sendto(payload.rstrip(), udp)
        stream.sendall(payload)
        wait.until(
            lambda _: (
                sum(s["accepted"] for s in get("collections/sessions")["sessions"])
                == revision * 2
            )
        )
        print("CLI, TCP and UDP", revision, version, kind)

    with (
        collector(cli, db, "udp") as (_, udp),
        collector(cli, db, "tcp") as (_, tcp),
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
        socket.create_connection(tcp, timeout=5) as stream,
    ):
        with server(cli, db) as origin:
            driver.get(origin + "/#parsers")
            inspect("1.0.0")
            click("Activate")
            find("dialog button", "Cancel").click()
            assert get("registry/active")["registry_revision"] == 0
            confirm("Activate", 1, "activate")
            demonstrate(1, "1.0.0", "firewall")
            driver.get(origin + "/#import")
            wait.until(
                lambda d: d.find_elements(
                    By.CSS_SELECTOR, '#import-parser option[value="lab-firewall"]'
                )
            )

            Select(find("#import-parser")).select_by_value("lab-firewall")
            driver.find_element(By.ID, "import-file").send_keys(str(synthetic))
            find("#import-preview").click()
            find("#import-events", "lab-firewall")
            find("#import-confirm-checkbox").click()
            find("#import-commit").click()
            find("#import-result", "1 event saved.")
        with server(cli, db) as origin:
            driver.get(origin + "/#parsers")
            assert get("registry/active")["parsers"] == [
                {"parser_id": "lab-firewall", "version": "1.0.0"}
            ]
            inspect("1.1.0")
            confirm("Switch to", 2, "switch")
            demonstrate(2, "1.1.0", "perimeter")
            confirm("Roll back to", 3, "rollback")
            demonstrate(3, "1.0.0", "firewall")
            click("Activation history")
            find('table[aria-label="Activation history"]', "rollback")
            capture("history")
            click("Back to version")
            click("Deactivate")
            find("dialog[open]", "Deactivate")
            command("registry", "deactivate", "lab-firewall", *args, "--yes")
            find("dialog button", "Confirm").click()
            find("dialog .state-error", "Registry changed")
            capture("validation-failure")
            find("dialog button", "Cancel").click()
            wait.until(
                lambda _: all(
                    s["registry_revision"] == 4
                    for s in get("collections/sessions")["sessions"]
                )
            )
            assert not command(
                "parse",
                synthetic,
                "--parser",
                "auto",
                *args,
                "--retain-unknown",
                code=1,
            )
            assert get("unknown/groups")["retention"]["observations"] == 12
            events = [
                json.loads(line)
                for line in command(
                    "search", *args, "--parser", "lab-firewall"
                ).splitlines()
            ]
            assert len(events) == 10
            expected = {1: first, 2: second, 3: first}
            for event in events:
                assert (
                    event["definition_sha256"]
                    == sha256(expected[event["registry_revision"]]).hexdigest()
                )
                assert (
                    get("events/" + event["event_id"] + "/verify")["status"]
                    == "verified"
                )
            print(
                "10 digested events across three revisions. Stale request rejected after CLI deactivation."
            )

    check_reprocessing(driver, server, cli, db, shots)
