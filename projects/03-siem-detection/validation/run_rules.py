#!/usr/bin/env python3
"""Runs v1 and v2 of each detection rule on the synthetic week and scores them.

This is a Python version of the rule logic. It does not run the SPL or KQL.

Usage: run_rules.py           print the results
       run_rules.py --write   also save results.json
       run_rules.py --check   fail if the results differ from results.json
"""
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from generate_events import build

RESULTS = Path(__file__).with_name("results.json")
PRIVILEGED = {"role.changed", "export.requested"}


def seconds(event):
    return datetime.fromisoformat(event["ts"].replace("Z", "+00:00")).timestamp()


def windows(events, name, size, *keys):
    groups = defaultdict(list)
    for e in events:
        if e["event"] == name:
            groups[(int(seconds(e) // size),) + tuple(e[k] for k in keys)].append(e)
    return groups


def brute_force(events, version):
    ok = windows(events, "login.success", 300, "actor_email", "actor_ip")
    failures = windows(events, "login.failure", 300, "actor_email", "actor_ip")
    return [hits for key, hits in failures.items()
            if len(hits) >= 10 and (version == 1 or key not in ok)]


def spraying(events, version):
    fires = []
    for hits in windows(events, "login.failure", 600, "actor_ip").values():
        accounts = {e["actor_email"] for e in hits}
        if len(accounts) >= 15 and (version == 1 or len(hits) / len(accounts) <= 2.0):
            fires.append(hits)
    return fires


def valid_account(events, version):
    limit = 3600 if version == 1 else 900
    seen, fires = set(), []
    actions = [e for e in events if e["sourcetype"] != "lendstack:auth"]
    for e in events:
        if e["event"] != "login.success":
            continue
        who = (e["actor_email"], e["actor_ip"])
        # The first address ever seen for a person is their starting point.
        known = who in seen or not any(s[0] == who[0] for s in seen)
        seen.add(who)
        if known:
            continue
        after = [a for a in actions if (a["actor_email"], a["actor_ip"]) == who
                 and 0 <= seconds(a) - seconds(e) <= limit]
        approvals = sum(a["event"] == "transfer.approved" for a in after)
        if version == 1:
            hit = bool(after)
        else:
            hit = approvals >= 3 or any(a["event"] in PRIVILEGED for a in after)
        if hit:
            fires.append([e] + after)
    return fires


RULES = {"T1110.001 brute force": (brute_force, "attack:bruteforce"),
         "T1110.003 spraying": (spraying, "attack:spray"),
         "T1078 valid account": (valid_account, "attack:valid-account")}


def score():
    events = build()
    results = {"events": len(events), "rules": {}}
    for name, (rule, attack) in RULES.items():
        planted = {e["actor_ip"] for e in events if e["label"] == attack}
        for version in (1, 2):
            fires = rule(events, version)
            true = [f for f in fires if any(e["label"] == attack for e in f)]
            caught = {e["actor_ip"] for f in true for e in f if e["label"] == attack}
            results["rules"][f"{name} v{version}"] = {
                "alerts": len(fires), "true": len(true), "false": len(fires) - len(true),
                "attacks_planted": len(planted), "attacks_caught": len(caught)}
    return results


if __name__ == "__main__":
    results = score()
    print(f"{results['events']} synthetic events\n")
    print(f"{'rule':<26}{'alerts':>7}{'true':>6}{'false':>7}{'caught':>10}")
    for name, r in results["rules"].items():
        print(f"{name:<26}{r['alerts']:>7}{r['true']:>6}{r['false']:>7}"
              f"{r['attacks_caught']:>6} of {r['attacks_planted']}")
    if "--write" in sys.argv:
        RESULTS.write_text(json.dumps(results, indent=2) + "\n")
    if "--check" in sys.argv:
        if json.loads(RESULTS.read_text()) != results:
            sys.exit("\nFAIL: results differ from results.json")
        print("\nPASS: results match results.json")
