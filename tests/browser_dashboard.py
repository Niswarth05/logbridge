"""Optional Chromium and Selenium end-to-end check with screenshot capture."""

import argparse
import json
import re
import signal
import socket
import sqlite3
import subprocess
from contextlib import closing, contextmanager
from pathlib import Path
from select import select
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from urllib.error import URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import urlopen

from selenium import webdriver
from selenium.common.exceptions import (
    StaleElementReferenceException,
    WebDriverException,
)
from selenium.webdriver.chrome.service import Service
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support import expected_conditions
from selenium.webdriver.support.select import Select
from selenium.webdriver.support.ui import WebDriverWait

from browser_columns import check_columns
from browser_generation import check_generation
from browser_registry import check_registry
from browser_semantic_review import check_semantic_review
from browser_semantics import check_semantics
from browser_studio import check_studio
from browser_variants import check_variants

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "datasets" / "samples"
MARKUP = '<img src="broken" onerror="window.logbridgeMarker=1">'
ADDRESS = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
LONG_LOG = (
    f"[UFW BLOCK] SRC={ADDRESS} NOTE={MARKUP} LABEL=demo\u202euser DATA={'x' * 6500}\n"
)


@contextmanager
def server(cli: Path, database: Path):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    with subprocess.Popen(
        [str(cli), "serve", "--db", str(database), "--port", str(port)],
        cwd=database.parent,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            for _ in range(50):
                if process.poll() is not None:
                    raise RuntimeError(process.stderr.read())
                try:
                    with urlopen(origin + "/api/v1/health", timeout=1):
                        break
                except URLError:
                    sleep(0.1)
            else:
                raise RuntimeError("LogBridge did not start")
            yield origin
        finally:
            process.terminate()


@contextmanager
def collector(cli: Path, database: Path, transport: str):
    with subprocess.Popen(
        [
            str(cli),
            "collect",
            "--transport",
            transport,
            "--port",
            "0",
            "--db",
            str(database),
        ],
        cwd=database.parent,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            assert process.stderr is not None
            assert select([process.stderr], [], [], 10)[0], (
                f"{transport} collector did not start"
            )
            line = process.stderr.readline()
            match = re.fullmatch(
                rf"logbridge: collecting {transport} on 127\.0\.0\.1:(\d+)\n", line
            )
            assert match, line
            yield process, ("127.0.0.1", int(match[1]))
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()


def ingest(cli: Path, directory: Path) -> tuple[Path, list[dict]]:
    records = (SAMPLES / "mixed.log").read_bytes()
    for name in ("ufw.log", "ssh.log", "nginx.log"):
        records += (SAMPLES / name).read_bytes() * 3
    source = directory / "synthetic.log"
    source.write_bytes(records + LONG_LOG.encode())
    database = directory / "events.sqlite3"
    result = subprocess.run(
        [str(cli), "parse", str(source), "--parser", "auto", "--db", str(database)],
        capture_output=True,
        check=False,
        text=True,
    )
    assert result.returncode == 1 and "unrecognized format" in result.stderr
    events = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(events) == 47
    return database, events


def check_browser(driver, origin: str, database: Path, events: list[dict], shots: Path):
    wait = WebDriverWait(
        driver, 8, ignored_exceptions=(StaleElementReferenceException,)
    )
    driver.get(origin + "/#overview")
    driver.execute_cdp_cmd(
        "Browser.grantPermissions",
        {
            "origin": origin,
            "permissions": ["clipboardReadWrite", "clipboardSanitizedWrite"],
        },
    )

    def element(selector):
        return wait.until(
            lambda browser: browser.find_element(By.CSS_SELECTOR, selector)
        )

    def text(selector, expected):
        wait.until(
            lambda browser: (
                expected in browser.find_element(By.CSS_SELECTOR, selector).text
            )
        )

    def click_button(label):
        wait.until(
            lambda browser: browser.find_element(
                By.XPATH, f'//button[normalize-space()="{label}"]'
            ).is_enabled()
        )
        driver.find_element(By.XPATH, f'//button[normalize-space()="{label}"]').click()

    def navigate(fragment, heading):
        driver.get(origin + "/#" + fragment)
        text("main h1", heading)

    def screenshot(name):
        assert driver.execute_script(
            "return document.documentElement.scrollWidth <= window.innerWidth + 1"
        ), name
        assert driver.save_screenshot(str(shots / (name + ".png")))

    def inspect(event):
        element(f'tr[data-event-id="{event["event_id"]}"] button').click()
        text("#inspector", event["event_id"])

    text(".metric-value", str(len(events)))
    text("#connection-label", "API connected")
    text(".recent-records .event-table", "Timestamp")
    screenshot("01-overview-desktop")
    for key, value, expected in (
        ("outcome", "failure", sum(event["outcome"] == "failure" for event in events)),
        ("action", "block", sum(event["action"] == "block" for event in events)),
        (
            "has_warnings",
            "true",
            sum(bool(event["validation_warnings"]) for event in events),
        ),
    ):
        element(f'.metric[href*="{key}={value}"]').click()
        text(".filter-chips", value)
        text(".table-toolbar .panel-description", f"{expected} matching event")
        navigate("overview", "Overview")
    element('.chart-row[href="#events?http_status=403"]').click()
    text(".filter-chips", "HTTP status: 403")
    text(".event-table tbody", "403")
    element("#nav-toggle").click()
    assert element("#shell").get_attribute("class").find("sidebar-collapsed") != -1
    element("#nav-toggle").click()

    navigate("events", "Events")
    text(".pagination", "1–25 of 47")
    assert not element(".advanced-filters").get_property("open")
    screenshot("02-events-desktop")
    Select(element('select[name="limit"]')).select_by_value("10")
    text(".pagination", "1–10 of 47")
    click_button("Next")
    text(".pagination", "11–20 of 47")
    click_button("Previous")
    text(".pagination", "1–10 of 47")
    Select(element('select[name="parser"]')).select_by_value("ssh")
    Select(element('select[name="outcome"]')).select_by_value("failure")
    click_button("Apply filters")
    text(".filter-chips", "failure")
    selected = next(
        event
        for event in events
        if event["parser_id"] == "ssh" and event["outcome"] == "failure"
    )
    inspect(selected)
    text(".inspector-body", "Unknown")
    click_button("Verify integrity")
    text(".verification-result", "Verified")
    screenshot("03-inspector-desktop")
    click_button("Copy event ID")
    assert (
        driver.execute_async_script(
            "const done = arguments[0]; navigator.clipboard.readText().then(done);"
        )
        == selected["event_id"]
    )
    click_button("Copy raw log")
    assert (
        driver.execute_async_script(
            "const done = arguments[0]; navigator.clipboard.readText().then(done);"
        )
        == selected["raw_log"]
    )
    click_button("Copy JSON")
    copied = driver.execute_async_script(
        "const done = arguments[0]; navigator.clipboard.readText().then(done);"
    )
    assert json.loads(copied) == selected
    driver.back()
    wait.until(
        lambda browser: not browser.find_element(By.ID, "inspector").is_displayed()
    )
    text(".filter-chips", "failure")
    driver.forward()
    text("#inspector", selected["event_id"])
    driver.switch_to.active_element.send_keys(Keys.ESCAPE)
    wait.until(
        lambda browser: not browser.find_element(By.ID, "inspector").is_displayed()
    )
    text(".filter-chips", "failure")
    click_button("Clear filters")
    text(".pagination", "1–10 of 47")

    navigate("parsers", "Parsers")
    text(".parser-grid", "Synthetic example")
    assert len(driver.find_elements(By.CSS_SELECTOR, ".parser-card")) == 3
    screenshot("04-parsers-desktop")
    navigate("integrity", "Integrity")
    text(".integrity-grid", "What verification checks")
    Select(element(".integrity-form select")).select_by_index(1)
    click_button("Verify integrity")
    text(".verification-result", "Verified")
    screenshot("05-integrity-desktop")
    event_input = element(".integrity-form input")
    event_input.clear()
    event_input.send_keys("unavailable")
    click_button("Verify integrity")
    text(".verification-result", "Event unavailable")

    selected = next(event for event in events if event["source_ip"] == ADDRESS)
    navigate("events?" + urlencode({"source_ip": ADDRESS}), "Events")
    inspect(selected)
    raw = element(".inspector-body pre").get_attribute("textContent")
    assert MARKUP in raw and len(raw) > 6500
    assert "demo\u202euser" in selected["raw_log"]
    assert r"demo\u202euser" in raw and "\u202e" not in raw
    assert (
        driver.execute_script("return localStorage.length + sessionStorage.length") == 0
    )
    assert not driver.find_elements(By.CSS_SELECTOR, "#inspector img")
    assert driver.execute_script("return window.logbridgeMarker === undefined")
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "UPDATE events SET event_json = ? WHERE event_id = ?",
            (json.dumps({**selected, "action": "allow"}), selected["event_id"]),
        )
    click_button("Verify integrity")
    text(".verification-result", "Digest mismatch")
    with closing(sqlite3.connect(database)) as connection, connection:
        connection.execute(
            "UPDATE events SET sha256 = NULL WHERE event_id = ?",
            (selected["event_id"],),
        )
    click_button("Verify integrity")
    text(".verification-result", "No recorded digest")
    close = element(".inspector-header button")
    driver.execute_script(
        "const b = document.querySelector('.inspector-body'); b.scrollTop = b.scrollHeight;"
    )
    assert driver.execute_script(
        "return document.querySelector('.inspector-body').scrollTop > 0"
    )
    assert driver.execute_script(
        "return arguments[0].getBoundingClientRect().top < 100", close
    )
    close.click()

    driver.execute_cdp_cmd(
        "Emulation.setDeviceMetricsOverride",
        {"width": 900, "height": 1024, "deviceScaleFactor": 1, "mobile": False},
    )
    navigate("overview", "Overview")
    text(".metric-value", "47")
    text(".recent-records .event-table", "Timestamp")
    screenshot("11-overview-tablet")

    driver.execute_cdp_cmd(
        "Emulation.setDeviceMetricsOverride",
        {"width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": True},
    )
    navigate("overview", "Overview")
    text(".metric-value", "47")
    text(".recent-records .event-table", "Timestamp")
    screenshot("06-overview-mobile")
    element("#nav-toggle").click()
    element('nav a[href="#events"]').click()
    text("main h1", "Events")
    text(".pagination", "1–25 of 47")
    screenshot("07-events-mobile")
    assert not element(".advanced-filters").get_property("open")
    element(".filter-summary").click()
    assert element('input[name="destination_ip"]').is_displayed()
    navigate("events?" + urlencode({"source_ip": ADDRESS}), "Events")
    inspect(selected)
    assert (
        driver.execute_script("return document.getElementById('inspector').offsetWidth")
        == 390
    )
    screenshot("08-inspector-mobile")
    navigate("parsers", "Parsers")
    text(".parser-grid", "Synthetic example")
    screenshot("09-parsers-mobile")
    navigate("integrity", "Integrity")
    text(".integrity-grid", "Verify an event")
    screenshot("10-integrity-mobile")


def check_import_browser(
    driver, origin: str, database: Path, source: Path, shots: Path
):
    wait = WebDriverWait(
        driver, 8, ignored_exceptions=(StaleElementReferenceException,)
    )
    driver.execute_cdp_cmd(
        "Emulation.setDeviceMetricsOverride",
        {"width": 1440, "height": 1160, "deviceScaleFactor": 1, "mobile": False},
    )
    driver.get(origin + "/")

    def element(selector):
        return wait.until(
            lambda browser: browser.find_element(By.CSS_SELECTOR, selector)
        )

    def text(selector, expected):
        wait.until(
            lambda browser: (
                expected in browser.find_element(By.CSS_SELECTOR, selector).text
            )
        )

    def screenshot(name):
        assert driver.execute_script(
            "return document.documentElement.scrollWidth <= window.innerWidth + 1"
        ), name
        assert driver.save_screenshot(str(shots / (name + ".png")))

    text(".metric-value", "0")
    element('nav a[href="#import"]').click()
    text("main h1", "Import")
    screenshot("12-import-before-preview")
    before = database.read_bytes()
    element("#import-file").send_keys(str(source))
    element("#import-preview").click()
    text("#import-summary", "Valid events")
    assert [
        item.text
        for item in driver.find_elements(By.CSS_SELECTOR, "#import-summary dd")
    ][:3] == ["5", "4", "1"]
    text("#import-diagnostics", "Line 2")
    text("#import-diagnostics", "unrecognized format")
    assert database.read_bytes() == before
    assert not element("#import-commit").is_enabled()
    screenshot("13-import-after-preview")
    element("#import-events tbody tr:last-child summary").click()
    preview = element("#import-events tbody tr:last-child pre")
    assert MARKUP in json.loads(preview.get_attribute("textContent"))["raw_log"]
    assert not driver.find_elements(By.CSS_SELECTOR, "#import-events img")
    assert driver.execute_script("return window.logbridgeMarker === undefined")

    element("#import-confirm-checkbox").click()
    element("#import-commit").click()
    text("#import-result", "4 events saved.")
    screenshot("14-import-complete")
    element("#import-view-events").click()
    text(".filter-chips", "Import ID")
    text(".pagination", "1–4 of 4")
    text(".event-table tbody", "403")
    element(".event-table tbody button").click()
    text("#inspector", "Import provenance")
    text("#inspector", source.name)
    verify = element("#inspector .inspector-section:nth-child(2) button")
    verify.click()
    text(".verification-result", "Verified")
    element(".inspector-header button").click()

    element('nav a[href="#import"]').click()
    dropzone = element(".import-dropzone")
    driver.execute_script(
        """
        const transfer = new DataTransfer();
        transfer.items.add(new File([arguments[0]], arguments[1], {type: "text/plain"}));
        arguments[2].dispatchEvent(
            new DragEvent("drop", {dataTransfer: transfer, bubbles: true})
        );
        """,
        source.read_text(),
        source.name,
        dropzone,
    )
    element("#import-preview").click()
    text("#import-duplicate", "This exact file is already imported.")
    assert not element("#import-commit").is_enabled()
    element("#import-cancel").click()
    text("#import-filename", "No file selected")
    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute("SELECT COUNT(*) FROM events").fetchone() == (4,)


def check_offline_docs(driver, origin: str, shots: Path) -> None:
    driver.get(origin + "/docs")
    wait = WebDriverWait(driver, 10)
    wait.until(lambda browser: browser.find_element(By.CSS_SELECTOR, ".info .title"))
    operation = driver.find_element(
        By.XPATH,
        '//button[contains(@class,"opblock-summary-control")][.//*[@data-path="/api/v1/health"]]',
    )
    operation.find_element(By.CSS_SELECTOR, ".opblock-summary-method").click()
    for selector in (".btn.try-out__btn", ".btn.execute"):
        wait.until(
            expected_conditions.element_to_be_clickable((By.CSS_SELECTOR, selector))
        ).click()
    response = wait.until(
        lambda browser: browser.find_element(
            By.CSS_SELECTOR, ".live-responses-table pre"
        )
    )
    assert json.loads(response.text)["status"] == "ok"
    assert driver.save_screenshot(str(shots / "15-offline-api-docs.png"))


def check_live_sources(
    driver, origin: str, cli: Path, database: Path, shots: Path
) -> None:
    wait = WebDriverWait(
        driver, 12, ignored_exceptions=(StaleElementReferenceException,)
    )

    def current(selector):
        return driver.find_element(By.CSS_SELECTOR, selector)

    def seen(selector, expected):
        wait.until(
            lambda browser: (
                expected in browser.find_element(By.CSS_SELECTOR, selector).text
            )
        )

    def count(key, expected):
        wait.until(lambda _: current(f'[data-counter="{key}"]').text == str(expected))

    def visible_inspector():
        section = driver.find_element(
            By.XPATH, '//*[@id="inspector"]//h3[.="Transport provenance"]/..'
        )
        driver.execute_script(
            "arguments[0].scrollIntoView({block: 'center'});", section
        )

    def screenshot(name):
        assert driver.execute_script(
            "return document.documentElement.scrollWidth <= window.innerWidth + 1"
        ), name
        assert driver.save_screenshot(str(shots / (name + ".png")))

    driver.execute_cdp_cmd(
        "Emulation.setDeviceMetricsOverride",
        {"width": 1440, "height": 1160, "deviceScaleFactor": 1, "mobile": False},
    )
    ufw, _, ssh, nginx, allow = (SAMPLES / "mixed.log").read_bytes().splitlines()
    driver.get(origin + "/#sources")
    seen("main h1", "Sources")
    count("received", 0)
    with (
        collector(cli, database, "udp") as (udp_process, udp),
        collector(cli, database, "tcp") as (tcp_process, tcp),
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
        socket.create_connection(tcp, timeout=5) as stream,
    ):
        sender.sendto(ufw, udp)
        sender.sendto(b"synthetic unrecognized fixture", udp)
        stream.sendall(ssh + b"\n" + str(len(nginx)).encode("ascii") + b" " + nginx)
        count("accepted", 3)
        count("rejected", 1)
        count("active_tcp_connections", 1)
        seen(".collection-diagnostics", "Malformed or unsupported record")
        assert (
            len(
                driver.find_elements(By.CSS_SELECTOR, '[data-session-status="running"]')
            )
            == 2
        )
        current("#collection-refresh-toggle").click()
        seen("#collection-refresh-toggle", "Resume")
        sender.sendto(allow, udp)
        deadline = monotonic() + 10
        while True:
            with closing(sqlite3.connect(database)) as connection:
                stored = connection.execute("SELECT count(*) FROM events").fetchone()[0]
            if stored == 4:
                break
            assert monotonic() < deadline
            sleep(0.025)
        assert current('[data-counter="accepted"]').text == "3"
        current("#collection-refresh-toggle").click()
        count("accepted", 4)
        count("received", 5)
        count("dropped", 0)
        screenshot("16-sources-desktop")

        peer_selector = '.observed-sources .source-event-link[href*="transport=tcp"]'
        seen(peer_selector, "127.0.0.1")
        current(peer_selector).click()
        seen(".filter-chips", "Observed peer IP")
        seen(".pagination", "1–2 of 2")
        current(".event-table tbody button").click()
        seen("#inspector", "Transport provenance")
        seen("#inspector", str(stream.getsockname()[1]))
        current("#inspector .inspector-section:nth-child(2) button").click()
        seen(".verification-result", "Verified")
        visible_inspector()
        screenshot("17-live-inspector-desktop")

        driver.execute_cdp_cmd(
            "Emulation.setDeviceMetricsOverride",
            {"width": 390, "height": 844, "deviceScaleFactor": 1, "mobile": True},
        )
        driver.get(origin + "/#sources")
        count("accepted", 4)
        screenshot("18-sources-mobile")
        current(peer_selector).click()
        seen(".pagination", "1–2 of 2")
        current(".event-table tbody button").click()
        seen("#inspector", "Transport provenance")
        visible_inspector()
        screenshot("19-live-inspector-mobile")

        for process in (udp_process, tcp_process):
            process.send_signal(signal.SIGINT)
            assert process.wait(timeout=5) == 0
        driver.get(origin + "/#sources")
        wait.until(
            lambda browser: (
                len(
                    browser.find_elements(
                        By.CSS_SELECTOR, '[data-session-status="stopped"]'
                    )
                )
                == 2
            )
        )
        count("active_tcp_connections", 0)
    print(
        "Live Sources verified 2 sessions, 2 sources, 5 received, 4 accepted, 1 rejected, and no drops."
    )


def check_external_network_blocked(driver) -> None:
    try:
        driver.get("https://logbridge-offline-probe.invalid/")
    except WebDriverException as error:
        assert "ERR_PROXY_CONNECTION_FAILED" in str(error), str(error)
    else:
        raise AssertionError("Chromium reached a non-loopback URL")
    driver.get_log("performance")


def check_only_loopback_requests(driver) -> None:
    requests = []
    for entry in driver.get_log("performance"):
        message = json.loads(entry["message"])["message"]
        if message["method"] == "Network.requestWillBeSent":
            requests.append(urlsplit(message["params"]["request"]["url"]))
    assert any(request.path == "/openapi.json" for request in requests)
    assert any(request.path == "/api/v1/health" for request in requests)
    assert all(
        request.hostname == "127.0.0.1"
        for request in requests
        if request.scheme in {"http", "https"}
    ), requests


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, default=ROOT / ".venv/bin/logbridge")
    parser.add_argument("--screenshots", type=Path, required=True)
    parser.add_argument(
        "--no-sandbox",
        action="store_true",
        help="use only in runners without Chromium sandbox support",
    )
    options = parser.parse_args()
    options.screenshots.mkdir(parents=True, exist_ok=True)
    chrome = webdriver.ChromeOptions()
    chrome.binary_location = "/usr/bin/chromium"
    chrome.add_argument("--headless=new")
    if options.no_sandbox:
        chrome.add_argument("--no-sandbox")
    chrome.add_argument("--disable-dev-shm-usage")
    chrome.add_argument("--window-size=1440,1080")
    chrome.add_argument("--disable-background-networking")
    chrome.add_argument("--disable-quic")
    chrome.set_capability("goog:loggingPrefs", {"performance": "ALL"})
    with (
        TemporaryDirectory(prefix="logbridge-browser-") as directory,
        socket.socket() as proxy,
    ):
        # Reserve a local proxy port without a listener so external connections fail.
        proxy.bind(("127.0.0.1", 0))
        chrome.add_argument(f"--proxy-server=http://127.0.0.1:{proxy.getsockname()[1]}")
        chrome.add_argument("--proxy-bypass-list=127.0.0.1")
        chrome.add_argument("--host-resolver-rules=MAP * ~NOTFOUND,EXCLUDE 127.0.0.1")
        temp = Path(directory)
        database, events = ingest(options.cli.absolute(), temp)
        service = Service("/usr/bin/chromedriver")
        with webdriver.Chrome(service=service, options=chrome) as driver:
            check_external_network_blocked(driver)
            with server(options.cli.absolute(), database) as origin:
                check_browser(driver, origin, database, events, options.screenshots)
                driver.execute_cdp_cmd("Emulation.clearDeviceMetricsOverride", {})
                check_offline_docs(driver, origin, options.screenshots)
            imports_db = temp / "imports.sqlite3"
            with closing(sqlite3.connect(imports_db)):
                pass
            source = temp / "synthetic-mixed.log"
            source.write_bytes(
                (SAMPLES / "mixed.log")
                .read_bytes()
                .replace(b"LEN=70 LEN=30", f"LEN=70 LEN=30 NOTE={MARKUP}".encode())
            )
            with server(options.cli.absolute(), imports_db) as origin:
                check_import_browser(
                    driver, origin, imports_db, source, options.screenshots
                )
            live_db = temp / "live.sqlite3"
            live_db.touch()
            with server(options.cli.absolute(), live_db) as origin:
                check_live_sources(
                    driver, origin, options.cli.absolute(), live_db, options.screenshots
                )
            empty = temp / "empty.sqlite3"
            with closing(sqlite3.connect(empty)):
                pass
            with server(options.cli.absolute(), empty) as origin:
                driver.get(origin)
                WebDriverWait(driver, 8).until(
                    lambda browser: (
                        "No stored events yet."
                        in browser.find_element(By.TAG_NAME, "main").text
                    )
                )
                empty.unlink()
                driver.find_element(By.ID, "refresh").click()
                WebDriverWait(driver, 8).until(
                    lambda browser: (
                        "Event database unavailable."
                        in browser.find_element(By.TAG_NAME, "main").text
                    )
                )
            studio = temp / "studio.sqlite3"
            studio.touch()
            with server(options.cli.absolute(), studio) as origin:
                check_studio(
                    driver, origin, options.cli.absolute(), studio, options.screenshots
                )
            generation = temp / "generation.sqlite3"
            generation.touch()
            with server(options.cli.absolute(), generation) as origin:
                check_generation(
                    driver,
                    origin,
                    options.cli.absolute(),
                    generation,
                    options.screenshots,
                )
            check_semantic_review(
                driver, server, options.cli.absolute(), temp, options.screenshots
            )
            check_registry(
                driver,
                server,
                collector,
                options.cli.absolute(),
                temp,
                options.screenshots,
            )
            check_semantics(
                driver, server, options.cli.absolute(), temp, options.screenshots
            )
            check_variants(
                driver, server, options.cli.absolute(), temp, options.screenshots
            )
            check_columns(
                driver, server, options.cli.absolute(), temp, options.screenshots
            )
            check_only_loopback_requests(driver)
    print(
        f"Chromium checks passed with external requests blocked. Screenshots: {options.screenshots}"
    )


if __name__ == "__main__":
    main()
