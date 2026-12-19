"""Review synthetic optional keys and typed Zeek metadata without exposing values."""

import sqlite3
import subprocess
from contextlib import closing
from pathlib import Path

from browser_generation import studio_controls


def check_semantics(driver, server, cli: Path, temp: Path, shots: Path):
    _, find, click, resize, capture = studio_controls(driver, shots, "semantics")
    source = temp / "semantic.txt"
    db = temp / "semantic.db"
    source.write_text(
        "LAB-FW seq=1 name=alpha srcaddr=192.0.2.1\n"
        "LAB-FW seq=2 name=beta srcaddr=2001:db8::1\n"
        "LAB-FW seq=3 name=gamma\n"
        "1700000000.123456\t192.0.2.5\t8000\t198.51.100.1\t80\ttcp\n"
        "1700000001.100000\t192.0.2.6\t53000\t198.51.100.2\t53\tudp\n"
    )
    response = subprocess.run(
        [cli, "parse", source, "--parser", "auto", "--db", db, "--retain-unknown"],
        capture_output=True,
    )
    assert response.returncode == 1 and not response.stdout
    with closing(sqlite3.connect(db)) as conn:
        ids = dict(conn.execute("SELECT line_number,group_id FROM unknown_samples"))
    before = db.read_bytes()
    with server(cli, db) as origin:
        resize(1440, 960)
        driver.get(origin + "/#studio?group=" + ids[1])
        find(".studio-identity", ids[1][:12])
        click("Suggested mappings")
        find("table[aria-label='Optional mappings']", "2 / 3")
        find("main", "Alias · SRCADDR")
        assert "192.0.2." not in find("main").text
        capture("optional")
        click("Edit mappings")
        assert not find("main button", "Accept all compatible").is_enabled()
        resize(1440, 960)
        driver.get(origin + "/#studio?group=" + ids[4])
        find(".studio-identity", ids[4][:12])
        click("Columns")
        driver.execute_script(
            "arguments[0].value=arguments[1];arguments[0].dispatchEvent(new Event('input',{bubbles:true}))",
            find("textarea[name=header]"),
            "#path\tconn\n#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n#types\ttime\taddr\tport\taddr\tport\tenum",
        )
        find(".column-form label", "Unix seconds").click()
        find(".column-form label", "I confirm the delimiter").click()
        click("Map columns")
        find("main", "Confirmed Zeek conn metadata")
        find("main", "Unix seconds")
        click("Accept all compatible")
        find(".mapping-feedback", "Mappings valid")
        assert "1700000000" not in find("main").text
        capture("zeek")
        click("Reset all")
        driver.switch_to.alert.accept()
    assert db.read_bytes() == before
