"""Offline approval checks using real UI choices, independent labels and SQLite."""

import json
import subprocess
from pathlib import Path

from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.expected_conditions import alert_is_present
from selenium.webdriver.support.ui import Select

from browser_generation import studio_controls


def check_semantic_review(driver, server, cli: Path, temp: Path, shots: Path):
    """Demonstrate swapped roles, a decoy verdict and all four assessment states."""
    db = temp / "semantic-review.db"
    source = temp / "firewall.txt"
    source.write_text(
        "SRC=192.0.2.10 DST=198.51.100.20 SPT=51234 DPT=443 PROTO=TCP ACTION=DENY SHADOW=ALLOW\n"
        "SRC=192.0.2.11 DST=198.51.100.21 SPT=51235 DPT=53 PROTO=UDP ACTION=ALLOW SHADOW=DENY\n"
    )
    # Separate, hand-labeled observation. SHADOW is a simulated opposite verdict.
    record = "SRC=192.0.2.15 DST=198.51.100.25 SPT=50500 DPT=80 PROTO=TCP ACTION=DENY SHADOW=ALLOW"
    expected = {
        "source_ip": "192.0.2.15",
        "destination_ip": "198.51.100.25",
        "source_port": 50500,
        "destination_port": 80,
        "action": "block",
    }

    def labels(name, values, raw=record):
        path = temp / (name + ".json")
        path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "fields": list(expected),
                    "samples": [
                        {"id": "edge-firewall", "record": raw, "expected": values}
                    ],
                }
            )
        )
        return path

    full = labels("reviewed", expected)
    equal = labels(
        "equal-ports",
        {**expected, "source_port": 80},
        record.replace("SPT=50500", "SPT=80"),
    )
    partial = labels("partial", {"action": "block"})
    rejected = labels("rejected", expected, "SYNTHETIC unknown test record")

    def ingest():
        result = subprocess.run(
            [cli, "parse", source, "--parser", "auto", "--retain-unknown", "--db", db],
            capture_output=True,
        )
        assert result.returncode == 1 and not result.stdout

    ingest()
    wait, find, click, resize, capture = studio_controls(driver, shots, "semantic")
    resize(1440, 960)

    def generate(version, changes):
        find("main tr", "SPT").find_element(By.TAG_NAME, "a").click()
        click("Suggested mappings")
        click("Edit mappings")
        click("Accept all compatible")
        for name, target in changes.items():
            Select(find(f'select[aria-label="Target for {name}"]')).select_by_value(
                target
            )
        wait.until(
            lambda d: find(".mapping-feedback").text.startswith(
                ("Mappings valid", "Valid with warnings")
            )
        )
        find("main button", "Generate parser").send_keys(Keys.ENTER)
        for name, value in dict(
            parser_id="edge-firewall",
            name="Edge firewall",
            version=version,
            category="network",
            event_type="firewall",
            source_type="lab",
        ).items():
            find(f'.draft-form [name="{name}"]').send_keys(value)
        for name in ("confirm_metadata", "confirm_detection"):
            find(f'.draft-form [name="{name}"]').click()
        click("Generate definition")
        find(".expectation-picker")

    def leave():
        find(".studio-back").click()
        wait.until(alert_is_present()).accept()
        find(".studio-search")

    def upload(path, state):
        find(".expectation-picker input").send_keys(str(path))
        find(".semantic-results .panel-heading", state)
        find(".draft-results", "Sample tests passed")

    def no_review():
        assert not any(
            "Review and register" in el.text
            for el in driver.find_elements(By.CSS_SELECTOR, "main button")
        )

    def post(extra):
        return driver.execute_async_script(
            """
            const [extra,done] = arguments;
            const {url,options,result}=window.lastTest;
            const body={...JSON.parse(options.body),approved:true,review_token:result.review_token,...extra};
            delete body.preview_index;
            fetch(url.replace('test-parser','register-parser'),{...options,signal:undefined,body:JSON.stringify(body)})
              .then(async r=>done([r.status,(await r.json()).error?.code])).catch(()=>done(null));
        """,
            extra,
        )

    with server(cli, db) as origin:
        driver.get(origin + "/#studio")
        find(".studio-search")
        # Capture only this synthetic test's own request to exercise the HTTP boundary.
        driver.execute_script("""
            const real=window.fetch;
            window.fetch=async (url, options)=>{
              const response=await real(url, options);
              if (String(url).endsWith('/test-parser') && response.ok)
                window.lastTest={url,options,result:await response.clone().json()};
              return response;
            };
        """)
        for version, changes, field, errors in [
            ("1.0", {"SRC": "destination_ip", "DST": "source_ip"}, "source_ip", 2),
            (
                "1.1",
                {"SPT": "destination_port", "DPT": "source_port"},
                "source_port",
                2,
            ),
            ("1.2", {"ACTION": "-", "SHADOW": "action"}, "action", 1),
        ]:
            generate(version, changes)
            if version == "1.1":
                upload(equal, "Partial")
                find(".semantic-results", "5 / 5 fields compared")
                find(".semantic-results", "source_port and destination_port")
                find(".semantic-results tr", "source_port").find_element(
                    By.CSS_SELECTOR, ".badge-warning"
                )
                find(".semantic-results tr", "action").find_element(
                    By.CSS_SELECTOR, ".badge-success"
                )
                assert post({}) == [422, "semantic_risk_required"]
                capture("equal-ports")
                click("Review and register")
                find(".registry-review", "Direction is unverified")
                find('input[name="acknowledge_semantic_risk"]')
                click("Back to tests")
            upload(full, "Failed")
            find(".semantic-results", f"{errors} mismatches")
            find(".semantic-results tr", field).find_element(
                By.CSS_SELECTOR, ".badge-danger"
            )
            no_review()
            if version == "1.0":
                capture("reversed")
                assert post(
                    {
                        "review_token": "1234567890." + "a" * 32 + "." + "a" * 64,
                        "acknowledge_semantic_risk": True,
                    }
                ) == [409, "semantic_failed"]
            leave()
        generate("1.3", {})
        upload(rejected, "Failed")
        find(".semantic-results", "No event produced")
        no_review()
        leave()
        generate("1.4", {})
        click("Test samples")
        find(".semantic-results .panel-heading", "Unassessed")
        assert post({}) == [422, "semantic_risk_required"]
        upload(partial, "Partial")
        assert post({}) == [422, "semantic_risk_required"]
        click("Review and register")
        form = find(".registry-review", "Partial")
        find('input[name="approved"]').click()
        risk = find('input[name="acknowledge_semantic_risk"]')
        assert not driver.execute_script("return arguments[0].checkValidity()", form)
        capture("risk")
        risk.click()
        assert driver.execute_script("return arguments[0].checkValidity()", form)
        click("Approve and register")
        find("main h2", "Parser registered")
        find("main", "Acknowledged at approval")
        driver.get(origin + "/#studio")
        find(".studio-search")
        generate("1.5", {})
        upload(full, "Passed")
        find(".semantic-results", "5 / 5 fields compared")
        capture("passed")
        assert post({"semantic": {"status": "passed"}}) == [422, "invalid_parameters"]
        assert post({"definition_sha256": "0" * 64}) == [409, "definition_changed"]
        click("Edit configuration")
        field = find('.draft-form [name="version"]')
        field.clear()
        field.send_keys("1.6")
        click("Generate definition")
        find(".expectation-picker")
        assert not driver.find_elements(By.CSS_SELECTOR, ".semantic-results")
        no_review()
        upload(full, "Passed")
        click("Review and register")
        find(".registry-review", "Expectations SHA-256")
        assert not driver.find_elements(
            By.CSS_SELECTOR, 'input[name="acknowledge_semantic_risk"]'
        )
        find('input[name="approved"]').click()
        click("Approve and register")
        find("main h2", "Parser registered")
        find("main", "Passed")
        driver.get(origin + "/#studio")
        find(".studio-search")
        generate("1.7", {})
        upload(full, "Passed")
        ingest()
        assert post({}) == [409, "samples_changed"]
        click("Review and register")
        find('input[name="approved"]').click()
        click("Approve and register")
        find(".draft-status", "samples changed")
        leave()
    print(
        "Independent review: equal ports, swaps, decoy action, rejected record, risk gates, approval, forgery and stale samples verified."
    )
