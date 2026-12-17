"""Exercise actual local downloads, the CLI and a loopback Studio with Selenium."""

import base64
import json
import subprocess
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from selenium.common.exceptions import StaleElementReferenceException
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.expected_conditions import alert_is_present
from selenium.webdriver.support.ui import Select, WebDriverWait


def studio_controls(driver, shots: Path, prefix: str):
    """Shared Studio navigation and responsive screenshot checks."""
    wait = WebDriverWait(
        driver, 8, ignored_exceptions=(StaleElementReferenceException,)
    )

    def find(selector, text=""):
        return wait.until(
            lambda d: next(
                (
                    e
                    for e in d.find_elements(By.CSS_SELECTOR, selector)
                    if e.is_displayed() and text in e.text
                ),
                False,
            ),
            selector + " " + text,
        )

    def click(text):
        find("main button", text).click()

    def resize(width, height):
        driver.execute_cdp_cmd(
            "Emulation.setDeviceMetricsOverride",
            {
                "width": width,
                "height": height,
                "mobile": width < 600,
                "deviceScaleFactor": 1,
            },
        )

    def capture(name):
        for mode, width, height in (
            ("desktop", 1440, 960),
            ("tablet", 900, 1024),
            ("mobile", 390, 844),
        ):
            resize(width, height)
            driver.execute_script("window.scrollTo(0,0)")
            assert driver.execute_script(
                "return document.documentElement.scrollWidth <= innerWidth + 1 && [...document.querySelectorAll('main .table-wrap')].every(e=>e.scrollWidth<=e.clientWidth+1)"
            ), (name, mode)
            size = driver.execute_cdp_cmd("Page.getLayoutMetrics", {})["cssContentSize"]
            if driver.find_elements(By.CSS_SELECTOR, "dialog[open]"):
                size = {"x": 0, "y": 0, "width": width, "height": height}
            png = driver.execute_cdp_cmd(
                "Page.captureScreenshot",
                {
                    "format": "png",
                    "captureBeyondViewport": True,
                    "clip": {**size, "scale": 1},
                },
            )
            (shots / f"{prefix}-{name}-{mode}.png").write_bytes(
                base64.b64decode(png["data"])
            )
        resize(1440, 960)

    return wait, find, click, resize, capture


def check_generation(driver, origin: str, cli: Path, db: Path, shots: Path):
    """Use only synthetic evidence and a fresh database within the temporary test directory."""
    temp = db.parent
    fixture = (
        Path(__file__).resolve().parents[1] / "datasets/samples/advanced-discovery.txt"
    )
    additional = temp / "discovery-extra.txt"
    additional.write_text(
        "SYN-FW|DENY|192.0.2.3|<img/onerror=alert(1)>\nSYN-FW|ALLOW|2001:db8::1|private\n"
        "peer=192.0.2.3\npeer=192.0.2.4\n"
        "TIME=[05/Dec/2026:16:04:56 +0530]|PORT=123|PROTO=UDP\n"
        "TIME=[05/Dec/2026:16:04:57 +0530]|PORT=321|PROTO=TCP\n"
    )

    def retain(source):
        result = subprocess.run(
            [cli, "parse", source, "--db", db, "--parser", "auto", "--retain-unknown"],
            capture_output=True,
        )
        assert result.returncode == 1 and result.stderr.count(
            b"unrecognized format"
        ) == len(source.read_bytes().splitlines())

    retain(fixture)
    retain(additional)
    before = db.read_bytes()
    downloads = temp / "downloads"
    downloads.mkdir()
    driver.execute_cdp_cmd(
        "Browser.setDownloadBehavior",
        {"behavior": "allow", "downloadPath": str(downloads)},
    )
    wait, find, click, resize, capture = studio_controls(driver, shots, "draft")

    def start(label, manual):
        find("main tr", label).find_element(By.TAG_NAME, "a").click()
        click("Suggested mappings")
        click("Edit mappings")
        if not manual:
            click("Accept all compatible")
        for name, target in manual.items():
            Select(find(f'select[aria-label="Target for {name}"]')).select_by_value(
                target
            )
        wait.until(
            lambda d: find(".mapping-feedback").text.startswith(
                ("Mappings valid", "Valid with warnings")
            )
        )
        find("main button", "Generate parser").send_keys(Keys.ENTER)
        find(".draft-form")

    def configure(name, category, marker=None):
        data = {
            "parser_id": "demo-" + name,
            "name": "Synthetic " + name,
            "version": "1.0.0",
            "category": category,
            "event_type": name,
            "source_type": "lab",
        }
        if marker:
            data["prefix"] = marker
        for field, value in data.items():
            find(f'.draft-form [name="{field}"]').send_keys(value)
        for field in ("confirm_metadata", "confirm_detection"):
            find(f'.draft-form [name="{field}"]').click()

    def leave():
        find(".studio-back").click()
        wait.until(alert_is_present()).accept()
        find(".studio-search")

    resize(1440, 960)
    driver.get(origin + "/#studio")
    find(".studio-search")
    for name, label, category, manual in [
        ("firewall", "SPT", "network", {}),
        ("gateway", "HTTP_STATUS", "web", {}),
        ("authentication", "AUTH_RESULT", "authentication", {}),
        (
            "manual",
            "PORT · STATUS",
            "network",
            {"PORT": "source_port", "STATUS": "http_status"},
        ),
        (
            "delimited",
            "Delimited",
            "network",
            {"Position 1": "action", "Position 2": "source_ip"},
        ),
    ]:
        start(label, manual)
        configure(name, category, "SYN-FW" if name == "delimited" else None)
        if name == "firewall":
            capture("configuration")
        click("Generate definition")
        text = find(".draft-json pre").get_attribute("textContent")
        if name == "firewall":
            capture("json")
            click("Copy definition")
            find(".draft-status", "copied")
        click("Download JSON")
        exported = downloads / f"demo-{name}.json"
        wait.until(lambda _, path=exported: path.exists() and path.stat().st_size)
        assert exported.read_bytes() == text.encode()
        subprocess.run(
            [cli, "parser", "validate", exported], check=True, capture_output=True
        )
        click("Test samples")
        find(".draft-results", "Sample tests passed")
        assert (
            "192.0.2." not in driver.page_source and "raw_log" not in driver.page_source
        )
        if name == "firewall":
            capture("passed")
        buttons = driver.find_elements(By.CSS_SELECTOR, ".draft-results button")
        assert len(buttons) == (2 if manual else 3)
        events = []
        for index in range(len(buttons)):
            find(f'button[aria-label="Preview event {index + 1}"]').click()
            record = json.loads(find(".draft-preview pre").get_attribute("textContent"))
            assert not driver.find_elements(By.CSS_SELECTOR, "main img")
            events.append(record)
            if name == "firewall" and index == 0:
                capture("preview")
            click("Hide preview")
            assert "raw_log" not in driver.page_source
        raw = temp / (name + ".txt")
        raw.write_bytes("".join(e["raw_log"] for e in events).encode())
        result = subprocess.run(
            [cli, "parser", "test", exported, raw], capture_output=True, check=True
        )

        def comparable(event):
            return {
                k: v for k, v in event.items() if k not in ("event_id", "processed_at")
            }

        assert [
            comparable(json.loads(line)) for line in result.stdout.splitlines()
        ] == [comparable(e) for e in events]
        assert not driver.execute_script(
            "return localStorage.length || sessionStorage.length"
        )
        print(
            name,
            len(events),
            "downloaded CLI matches",
            sum(len(e["validation_warnings"]) for e in events),
            "warnings",
        )
        if name == "firewall":
            click("Edit configuration")
            for el in driver.find_elements(By.NAME, "contains"):
                if el.get_attribute("value") not in (" DST=", " PROTO="):
                    el.click()
            find('[name="confirm_detection"]').click()
            click("Generate definition")
            click("Test samples")
            find(".draft-results", "Detection matched 1 unrelated record")
            capture("failed")
        leave()
    # Save only the five successful synthetic exports and their exact CLI inputs.
    with ZipFile(
        shots / "synthetic-drafts.zip", "w", compression=ZIP_DEFLATED
    ) as bundle:
        for definition in sorted(downloads.glob("demo-*.json")):
            bundle.write(definition, definition.name)
            bundle.write(
                temp / (definition.stem.removeprefix("demo-") + ".txt"),
                definition.stem + ".txt",
            )
    start("peer", {"peer": "source_ip"})
    find(".draft-review", "Detection needs")
    assert not find("button", "Generate definition").is_enabled()
    leave()
    start("TIME · PORT", {"TIME": "original_timestamp"})
    configure("unsupported", "network")
    click("Generate definition")
    find(".draft-status", "ISO timestamp")
    leave()
    assert db.read_bytes() == before
    start("SPT", {})
    configure("stale", "network")
    click("Generate definition")
    find(".draft-json")
    click("Test samples")
    find(".draft-results", "Sample tests passed")
    retain(fixture)
    changed = db.read_bytes()
    click("Test samples")
    find(".draft-status", "samples changed")
    assert not driver.find_elements(By.CSS_SELECTOR, ".draft-results")
    assert db.read_bytes() == changed
    leave()
    print(
        "Draft checks passed including false positive, insufficient evidence, unsupported timestamp, stale revision and database immutability."
    )
