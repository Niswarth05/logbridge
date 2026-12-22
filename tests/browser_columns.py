"""Offline Studio exercises with synthetic native data only."""

import json
import subprocess
from pathlib import Path

from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import Select

from browser_generation import studio_controls


def check_columns(driver, server, cli: Path, temp: Path, shots: Path):
    root = Path(__file__).resolve().parents[1] / "datasets/samples"
    wait, find, click, resize, capture = studio_controls(driver, shots, "columns")
    resize(1440, 960)
    for suffix in ("csv", "tsv"):
        db = temp / ("native-" + suffix + ".db")
        source = root / ("native-columns." + suffix)
        res = subprocess.run(
            [cli, "parse", source, "--parser", "auto", "--retain-unknown", "--db", db],
            capture_output=True,
        )
        assert res.returncode == 1 and not res.stdout
        with server(cli, db) as origin:
            driver.get(origin + "/#studio")
            find("main .studio-table a").click()
            click("Columns")
            find("table[aria-label='Column evidence']")
            assert "192.0.2." not in find("main").text
            find(".column-form", "Automatic detection stays off")
            if suffix == "csv":
                find("textarea[name=header]").send_keys(
                    "SRC,DST,Destination Port,Protocol,Note,Spare"
                )
            else:
                find(".column-form input[type=checkbox]").click()
                Select(find(".column-grid label:last-child select")).select_by_value(
                    "flow"
                )
                find(".column-form", "Requires two IP addresses")
                assert not find(".column-form input[type=checkbox]").is_selected()
                # Pasting tabs through the input event avoids keyboard focus changes.
                driver.execute_script(
                    "arguments[0].value=arguments[1]; arguments[0].dispatchEvent(new Event('input',{bubbles:true}))",
                    find("textarea[name=header]"),
                    "#separator \\x09\n#fields\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tlabels",
                )
            find(".column-form input[type=checkbox]").click()
            capture(suffix + "-review")
            click("Map columns")
            click("Accept all compatible")
            if suffix == "tsv":
                find(".mapping-feedback", "both addresses")
                for i, target in enumerate(
                    ("source_ip", "source_port", "destination_ip", "destination_port")
                ):
                    Select(
                        find(f"select[aria-label^='Target for Column {i} ']")
                    ).select_by_value(target)
            find(".mapping-feedback", "Mappings valid")
            capture(suffix + "-editor")
            find("main button", "Generate parser").send_keys(Keys.ENTER)
            for key, value in dict(
                parser_id="native-" + suffix,
                name="Synthetic " + suffix.upper(),
                version="1.0.0",
                category="network",
                event_type="connection",
                source_type="lab",
            ).items():
                find(f".draft-form [name={key}]").send_keys(value)
            for field in ("confirm_metadata", "confirm_detection"):
                find(f".draft-form [name={field}]").click()
            click("Generate definition")
            spec = json.loads(find(".draft-json pre").get_attribute("textContent"))
            assert spec["schema_version"] == 2
            assert spec["detect"]["mode"] == ("explicit" if suffix == "csv" else "flow")
            click("Test samples")
            find(".draft-results", "Sample tests passed")
            click("Preview event")
            event = json.loads(find(".draft-preview pre").get_attribute("textContent"))
            assert event["raw_log"] in source.read_text().splitlines(keepends=True)
            assert event["network_protocol"] in ("TCP", "UDP")
            capture(suffix + "-preview")
            click("Review and register")
            find('input[name="acknowledge_semantic_risk"]').click()
            find('input[name="approved"]').click()
            click("Approve and register")
            find("main h2", "Parser registered")
            capture(suffix + "-registered")
