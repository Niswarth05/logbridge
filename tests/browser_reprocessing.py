"""Offline browser review of historical samples in the synthetic registry lab."""

import json
import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

from selenium.webdriver.common.by import By

from browser_generation import studio_controls


def check_reprocessing(driver, server, cli: Path, db: Path, shots: Path):
    """Confirm two independent batches and check previous event and observation bytes."""
    wait, find, click, resize, capture = studio_controls(driver, shots, "reprocessing")

    def command(*args):
        return subprocess.run(
            [cli, *args, "--db", db], check=True, capture_output=True
        ).stdout

    def snapshot(table):
        with closing(sqlite3.connect(db)) as con:
            return con.execute("SELECT * FROM " + table + " ORDER BY rowid").fetchall()

    prior = snapshot("events")
    retained = snapshot("unknown_samples")
    command("registry", "activate", "lab-firewall", "1.0.0", "--yes")
    with server(cli, db) as origin:

        def start():
            driver.get(origin + "/#studio")
            find("main tr", "SPT").find_element(By.TAG_NAME, "a").click()
            click("Reprocess samples")
            click("Preview retained samples")
            find("main", "Reprocessing preview")

        start()
        assert (
            len(driver.find_elements(By.CSS_SELECTOR, "main .draft-check input")) == 4
        )
        assert "192.0.2." not in find("main").text
        capture("preview")
        check = find("main .draft-check input")
        check.click()
        assert not find("main button", "Review and save").is_enabled()
        check.click()
        click("Inspect event")
        find("main pre", "raw_log")
        click("Hide event")
        click("Review and save")
        find("dialog[open]", "4 new events")
        capture("confirmation")
        assert snapshot("events") == prior
        find("dialog button", "Confirm and save").click()
        find("main", "Batch saved")
        capture("success")
        first = json.loads(command("reprocess", "history"))["batches"][0]
        assert first["successful"] == 4
        click("Preview retained samples")
        find("main", "Already processed")
        assert not find("main button", "Review and save").is_enabled()
        capture("duplicates")
        find("main a", "Reprocessing history").click()
        find('table[aria-label="Reprocessing history"] tbody a').click()
        find("main a", "View batch events").click()
        find(".event-table tbody button").click()
        find("#inspector", first["batch_id"])
        assert "reprocessing_batch=" in driver.current_url
        assert len(driver.find_elements(By.CSS_SELECTOR, ".event-table tbody tr")) == 4
        section = find(".inspector-section", "Reprocessing provenance")
        # The Events table behind this modal intentionally scrolls horizontally.
        # Check the visible inspector and document at each viewport instead.
        for mode, width, height in (
            ("desktop", 1440, 960),
            ("tablet", 900, 1024),
            ("mobile", 390, 844),
        ):
            resize(width, height)
            assert driver.execute_script(
                """
              const section = arguments[0];
              section.scrollIntoView({block:"start"});
              const box = section.getBoundingClientRect();
              const body = section.closest(".inspector-body");
              return document.documentElement.scrollWidth <= innerWidth + 1 &&
                body.scrollWidth <= body.clientWidth + 1 &&
                box.top >= 0 && box.top < innerHeight && box.right <= innerWidth + 1;
            """,
                section,
            ), mode
            driver.save_screenshot(str(shots / f"reprocessing-provenance-{mode}.png"))
        resize(1440, 960)
        find(".inspector-header button").click()
        wait.until(lambda d: not d.find_element(By.ID, "inspector").is_displayed())
        command("registry", "activate", "lab-firewall", "1.1.0", "--yes")
        start()
        click("Review and save")
        confirm = find("dialog button", "Confirm and save")
        assert not confirm.is_enabled()
        find("dialog input").click()
        confirm.click()
        find("main", "Batch saved")
        assert len(driver.find_elements(By.LINK_TEXT, "Prior event")) == 4
        saved = json.loads(command("reprocess", "history"))
        assert saved["total"] == 2
        second = saved["batches"][0]
        assert second["repeat_count"] == 4
        for report in (first, second):
            batch = report["batch_id"]
            events = command("search", "--reprocessing-batch", batch).splitlines()
            assert len(events) == 4
            for event in events:
                item = json.loads(event)
                assert item["definition_sha256"] == report["definition_sha256"]
                command("verify", item["event_id"])
        assert snapshot("events")[: len(prior)] == prior
        assert snapshot("unknown_samples") == retained
        print(
            "Historical review: 4 saved, 4 duplicates skipped, 4 linked repeats. 8 verified. 10 earlier events and 12 retained observations unchanged."
        )

    with server(cli, db) as origin:
        driver.get(origin + "/#studio?history=1")
        find('table[aria-label="Reprocessing history"]', "1.1.0")
        assert len(driver.find_elements(By.CSS_SELECTOR, "main tbody tr")) == 2
        find("main tbody a").click()
        find("main", second["batch_id"])
        print("Restart recovered both committed batches and version links.")
