"""Exercise approval and version review across real loopback server restarts."""

import json
import subprocess
from hashlib import sha256
from pathlib import Path

from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys

from browser_generation import studio_controls


def check_registry(driver, server, cli: Path, temp: Path, shots: Path):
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
        find(".mapping-feedback", "Mappings valid")
        find("main button", "Generate parser").send_keys(Keys.ENTER)
        for field, value in {
            "parser_id": "lab-firewall",
            "name": "Lab firewall" if version == "1.0.0" else "Lab perimeter firewall",
            "version": version,
            "category": "network",
            "event_type": "firewall",
            "source_type": "lab",
        }.items():
            find(f'.draft-form [name="{field}"]').send_keys(value)
        for field in ("confirm_metadata", "confirm_detection"):
            find(f'.draft-form [name="{field}"]').click()
        click("Generate definition")
        payload = find(".draft-json pre").get_attribute("textContent").encode()
        click("Test samples")
        find(".draft-results", "Sample tests passed")
        click("Review and register")
        panel = find(".registry-review", "0 potential false positives")
        assert (
            sha256(payload).hexdigest() in panel.text and "192.0.2." not in panel.text
        )
        assert not driver.execute_script("return arguments[0].checkValidity()", panel)
        find(".registry-review textarea").send_keys(
            "Synthetic firewall reviewed. <img> is plain text."
        )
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
