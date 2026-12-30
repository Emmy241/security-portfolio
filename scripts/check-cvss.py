#!/usr/bin/env python3
"""Checks the CVSS v3.1 base score in every finding against its vector.

Each finding has one row like:
| **CVSS 3.1** | 6.5 Medium (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`) |

Exits 1 if a finding has no such row, or if the score or band is wrong.
Formula: https://www.first.org/cvss/v3.1/specification-document (section 7.1)
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROW = re.compile(r"\| \*\*CVSS 3\.1\*\* \| ([\d.]+) (\w+) \(`([^`]+)`\)")

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
}
PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def roundup(value):
    """Rounds up to one decimal, as defined in appendix A of the standard."""
    n = round(value * 100000)
    return n / 100000 if n % 10000 == 0 else (n // 10000 + 1) / 10


def base_score(vector):
    m = dict(part.split(":") for part in vector.split("/"))
    if set(m) != {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}:
        raise ValueError(f"not a full base vector: {vector}")
    iss = 1 - (1 - CIA[m["C"]]) * (1 - CIA[m["I"]]) * (1 - CIA[m["A"]])
    changed = m["S"] == "C"
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = (8.22 * WEIGHTS["AV"][m["AV"]] * WEIGHTS["AC"][m["AC"]]
                      * PR[m["S"]][m["PR"]] * WEIGHTS["UI"][m["UI"]])
    if impact <= 0:
        return 0.0
    return roundup(min((1.08 if changed else 1) * (impact + exploitability), 10))


def band(score):
    for limit, name in ((9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.1, "Low")):
        if score >= limit:
            return name
    return "None"


def main():
    # Published examples, so a mistake in the formula shows up here.
    assert base_score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert base_score("AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N") == 6.4
    assert base_score("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1

    failed = False
    for path in sorted(ROOT.glob("projects/*/findings/*.md")):
        row = ROW.search(path.read_text(encoding="utf-8"))
        if not row:
            print(f"FAIL  {path.name}: no CVSS 3.1 row")
            failed = True
            continue
        stated, stated_band, vector = row.groups()
        score = base_score(vector)
        ok = float(stated) == score and stated_band == band(score)
        failed |= not ok
        print(f"{'ok  ' if ok else 'FAIL'}  {path.stem[:3]}  {score} {band(score):8}  {vector}"
              + ("" if ok else f"  (finding says {stated} {stated_band})"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
