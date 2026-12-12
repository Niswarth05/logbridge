"""Offline Chromium discovery checks using the shared loopback test server."""

import base64
import json
import subprocess
from pathlib import Path
from urllib.request import urlopen

from selenium.common.exceptions import StaleElementReferenceException
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.expected_conditions import alert_is_present
from selenium.webdriver.support.ui import Select, WebDriverWait


def check_studio(driver, origin: str, cli: Path, database: Path, shots: Path) -> None:
    """Inspect real synthetic groups at three widths, including retention changes."""
    wait = WebDriverWait(
        driver, 8, ignored_exceptions=(StaleElementReferenceException,)
    )
    fixture = (
        Path(__file__).resolve().parents[1] / "datasets/samples/advanced-discovery.txt"
    )

    def retain(source, *args):
        result = subprocess.run(
            [
                str(cli),
                "parse",
                str(source),
                "--db",
                str(database),
                "--parser",
                "auto",
                "--retain-unknown",
                *args,
            ],
            capture_output=True,
        )
        assert result.returncode == 1 and not result.stdout
        assert result.stderr.count(b"unrecognized format") == len(
            source.read_bytes().splitlines()
        )

    def find(selector, text=""):
        def visible(browser):
            for el in browser.find_elements(By.CSS_SELECTOR, selector):
                if el.is_displayed() and text in el.text:
                    return el

        return wait.until(visible, f"Waiting for {selector} {text}")

    def click(label):
        find("main button", label).click()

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
        driver.execute_script("window.scrollTo(0,0)")
        assert driver.execute_script("""return document.documentElement.scrollWidth <= innerWidth + 1 &&
            [...document.querySelectorAll('main .table-wrap')].every(e=>e.scrollWidth<=e.clientWidth+1)"""), (
            name
        )
        metrics = driver.execute_cdp_cmd("Page.getLayoutMetrics", {})["cssContentSize"]
        image = driver.execute_cdp_cmd(
            "Page.captureScreenshot",
            {
                "format": "png",
                "captureBeyondViewport": True,
                "clip": {**metrics, "scale": 1},
            },
        )
        (shots / (name + ".png")).write_bytes(base64.b64decode(image["data"]))

    def raw_requests():
        return driver.execute_script(
            "return performance.getEntriesByType('resource').filter(e=>e.name.includes('/samples?')).length"
        )

    def groups():
        with urlopen(origin + "/api/v1/unknown/groups", timeout=5) as response:
            return json.load(response)["groups"]

    resize(1440, 960)
    driver.get(origin + "/#overview")
    find('a[data-page="studio"]').click()
    find("main .state", "No unknown groups")
    capture("studio-empty-desktop")
    resize(390, 844)
    capture("studio-empty-mobile")
    retain(fixture)
    before = database.read_bytes()
    index = groups()
    assert len(index) == 4
    firewall = next(g for g in index if g["field_count"] == 6)
    for mode, width, height in (("desktop", 1440, 960), ("mobile", 390, 844)):
        resize(width, height)
        driver.get(origin + "/#studio")
        find("#refresh").click()
        find("main .pagination", "1–4 of 4")
        assert [
            e.text
            for e in driver.find_elements(By.CSS_SELECTOR, ".studio-metrics strong")
        ] == ["4", "11", "11", "0"]
        capture("studio-groups-" + mode)
        search = find(".studio-search input")
        search.send_keys(firewall["group_id"][:15], Keys.ENTER)
        find("main .pagination", "1–1 of 1")
        click("Reset")
        find("main .pagination", "1–4 of 4")
        link = find('a[title="' + firewall["group_id"] + '"]')
        link.send_keys(Keys.ENTER)
        find(".studio-identity", firewall["group_id"])
        capture("studio-overview-" + mode)
        count = raw_requests()
        click("Samples")
        find(".studio-prompt", "hidden")
        capture("studio-hidden-" + mode)
        assert raw_requests() == count
        click("Reveal samples")
        find(".studio-sample pre", "SPT=")
        assert raw_requests() == count + 1
        capture("studio-samples-" + mode)
        assert not driver.execute_script(
            "return localStorage.length || sessionStorage.length"
        )
        assert "SPT=" not in driver.current_url
        click("Hide samples")
        find(".studio-prompt")
        assert "SPT=" not in driver.page_source
        click("Structure")
        find("main table", "SPT")
        capture("studio-structure-" + mode)
        click("Suggested mappings")
        find(".studio-inspection", "6 suggested")
        capture("studio-mappings-" + mode)
        find(".studio-back").click()
        find("main .pagination", "1–4 of 4")
        unresolved = next(g for g in index if "PORT" in g["key_preview"])
        find('a[title="' + unresolved["group_id"] + '"]').click()
        click("Suggested mappings")
        find(".studio-inspection", "3 withheld")
        capture("studio-unresolved-" + mode)
        find(".studio-back").click()
        find("main .pagination", "1–4 of 4")
        for key, name, expected in (
            ("AUTH_RESULT", "authentication", "UTC unavailable"),
            ("HTTP_STATUS", "web", "UTC eligible"),
        ):
            group = next(g for g in index if key in g["key_preview"])
            find('a[title="' + group["group_id"] + '"]').click()
            click("Suggested mappings")
            find(".studio-inspection", expected)
            capture("studio-" + name + "-" + mode)
            find(".studio-back").click()
            find("main .pagination", "1–4 of 4")
    resize(900, 1024)
    capture("studio-groups-tablet")
    assert database.read_bytes() == before

    def edit(group):
        find('a[title="' + group["group_id"] + '"]').click()
        click("Suggested mappings")
        find("button", "Edit mappings").send_keys(Keys.ENTER)
        find(".mapping-summary", "0 Mapped")

    def choose(field, target):
        control = Select(find('select[aria-label="Target for ' + field + '"]'))
        assert len(control.options) == 11
        control.select_by_value(target)

    def discard():
        click("Cancel")
        wait.until(alert_is_present()).accept()
        find("button", "Edit mappings")
        find(".studio-back").click()
        find("main .pagination", "1–4 of 4")

    auth = next(g for g in index if "AUTH_RESULT" in g["key_preview"])
    requests_before = raw_requests()
    for mode, width, height in (
        ("desktop", 1440, 960),
        ("tablet", 900, 1024),
        ("mobile", 390, 844),
    ):
        resize(width, height)
        edit(firewall)
        capture("editor-start-" + mode)
        find('button[aria-label="Accept SRC"]').send_keys(Keys.ENTER)
        find(".mapping-summary", "1 Mapped")
        find('button[aria-label="Reject DST"]').click()
        click("Accept all compatible")
        find(".mapping-summary", "5 Mapped")
        assert find('select[aria-label="Target for DST"]').get_attribute("value") == "-"
        find('button[aria-label="Reset DST"]').click()
        click("Accept all compatible")
        find(".mapping-summary", "6 Mapped")
        click("Validate mappings")
        find(".mapping-feedback", "Mappings valid")
        capture("editor-valid-" + mode)
        choose("DST", "source_ip")
        choose("SPT", "outcome")
        find(".mapping-summary", "3 Blocking errors")
        assert (
            len(driver.find_elements(By.CSS_SELECTOR, "select[aria-invalid=true]")) == 3
        )
        find(".mapping-explanation", "recognized authentication")
        capture("editor-errors-" + mode)
        click("Go to first issue")
        assert (
            driver.switch_to.active_element.get_attribute("aria-label")
            == "Target for SRC"
        )
        choose("DST", "destination_ip")
        choose("SPT", "source_port")
        find(".mapping-feedback", "Mappings valid")
        click("Reset all")
        wait.until(alert_is_present()).accept()
        find(".mapping-summary", "0 Mapped")
        choose("DST", "source_ip")
        click("Accept all compatible")
        find(".mapping-summary", "5 Mapped")
        find(".mapping-feedback", "Mappings valid")
        find("main table", "Overridden")
        assert not find('select[aria-label="Target for SRC"]').get_attribute("value")
        click("Structure")
        wait.until(alert_is_present()).dismiss()
        find(".mapping-summary", "5 Mapped")
        find(".studio-back").click()
        wait.until(alert_is_present()).dismiss()
        assert firewall["group_id"] in driver.current_url
        discard()
        edit(unresolved)
        assert not find("button", "Accept all compatible").is_enabled()
        choose("PORT", "source_port")
        choose("STATUS", "http_status")
        choose("PROTO", "network_protocol")
        find(".mapping-explanation", "outside the supported protocol")
        choose("PROTO", "-")
        find(".mapping-feedback", "Mappings valid")
        find("main table", "Manual")
        capture("editor-manual-" + mode)
        discard()
        edit(auth)
        click("Accept all compatible")
        find(".mapping-feedback", "Valid with warnings")
        find(".mapping-summary", "1 Warning")
        find(".mapping-explanation", "lack a time zone")
        capture("editor-warning-" + mode)
        assert not driver.execute_script(
            "return localStorage.length || sessionStorage.length"
        )
        assert "original_timestamp" not in driver.current_url
        discard()
    # Even a same-origin caller with the real token cannot supply its own evidence.
    status = driver.execute_async_script(
        """
        const [id, done] = arguments;
        const base = "/api/v1/unknown/groups/" + id;
        (async () => {
          const { token } = await (await fetch("/api/v1/imports/csrf")).json();
          const { revision, suggested } = await (await fetch(base + "/suggestions")).json();
          const mappings = suggested.map(({position, key, target}) => ({position, key, target}));
          mappings[0].evidence = {valid_ip: 2};
          const response = await fetch(base + "/validate-mappings", {
            method: "POST",
            headers: {"Content-Type": "application/json", "X-LogBridge-CSRF": token},
            body: JSON.stringify({revision, mappings}),
          });
          done(response.status);
        })().catch(() => done(0));
    """,
        firewall["group_id"],
    )
    assert status == 422
    assert raw_requests() == requests_before
    assert database.read_bytes() == before
    print(
        "Editor verified on desktop, tablet and mobile with no raw requests or database changes."
    )

    source = database.parent / "untrusted.txt"
    payload = "<img/src=x/onerror=window.studioMarker=1>"
    source.write_text(
        "".join(f"{'K' * 64}={payload} note={'x' * 4000} seq={i}\n" for i in range(5))
    )
    retain(source)
    find("#refresh").click()
    find("main .pagination", "1–5 of 5")
    find("main table .event-link").click()
    click("Structure")
    find("main table", "K" * 64)
    assert payload not in driver.page_source
    click("Samples")
    click("Reveal samples")
    find("main pre", payload)
    click("Next")
    find("main .pagination", "4–5 of 5")
    assert not driver.find_elements(By.CSS_SELECTOR, "main img")
    assert not driver.execute_script("return window.studioMarker")
    assert driver.execute_script(
        "return document.documentElement.scrollWidth <= innerWidth + 1"
    )
    click("Structure")
    find("main table", "K" * 64)
    assert payload not in driver.page_source
    click("Suggested mappings")
    click("Edit mappings")
    choose("seq", "source_port")
    find(".mapping-feedback", "Mappings valid")
    retain(source, "--unknown-samples-per-group", "2")
    after_eviction = database.read_bytes()
    click("Validate mappings")
    find(".mapping-feedback", "samples changed")
    assert database.read_bytes() == after_eviction
    click("Cancel")
    wait.until(alert_is_present()).accept()
    find('main [role="alert"]', "samples changed")
    click("Samples")
    click("Reveal samples")
    find('main [role="alert"]', "samples changed")
    assert payload not in driver.page_source
    find("#refresh").click()
    find(".studio-identity")
    click("Samples")
    click("Reveal samples")
    find("main .pagination", "1–2 of 2")
    find(".studio-back").click()
    find("main .pagination", "1–5 of 5")
    source.write_text("".join(f"unknown{i}=one\n" for i in range(7)))
    retain(source)
    find("#refresh").click()
    find("main .pagination", "1–10 of 12")
    click("Next")
    find("main .pagination", "11–12 of 12")
    click("Previous")
    find("main .pagination", "1–10 of 12")
    find("main table .event-link").click()
    find(".studio-inspection", "Insufficient evidence")
    click("Suggested mappings")
    find("main table", "Insufficient evidence")
    source.write_text("SPT=1 SPORT=2\nSPT=3 SPORT=4\n")
    retain(source, "--unknown-max-groups", "1")
    click("Structure")
    find('main [role="alert"]', "no longer retained")
    find(".studio-back").click()
    find("main .pagination", "1–1 of 1")
    find("main table .event-link").click()
    click("Suggested mappings")
    find("main table", "Conflicting")
    for mode, width, height in (("desktop", 1440, 960), ("mobile", 390, 844)):
        resize(width, height)
        capture("studio-conflict-" + mode)
    database.rename(database.with_suffix(".offline"))
    find("#refresh").click()
    find('main [role="alert"]', "database is unavailable")
    assert str(database) not in driver.page_source
    for mode, width, height in (("desktop", 1440, 960), ("mobile", 390, 844)):
        resize(width, height)
        capture("studio-error-" + mode)
    print(
        "Studio verified 4 groups, 11 observations, private reveal, eviction, conflicts, pagination and errors."
    )
