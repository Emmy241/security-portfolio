#!/usr/bin/env python3
"""Writes a synthetic week of LendStack logs for testing the detection rules.

The data is made up. It uses LendStack's log format, a fixed random seed and
documentation-only IP ranges, so every run gives the same file. Attacks and
look-alike activity are planted in known amounts and labelled in the "label"
field. The rules never read that field: only the scoring step does.

Usage: generate_events.py > events.ndjson
"""
import json
import random
from datetime import datetime, timedelta, timezone

SEED = 241
START = datetime(2026, 11, 2, tzinfo=timezone.utc)   # Monday
TENANTS = ["acme-lending", "beta-credit", "gamma-finance"]
OFFICE = {t: f"198.51.100.{10 + i}" for i, t in enumerate(TENANTS)}


def build():
    rng = random.Random(SEED)
    events = []

    def at(day, hour, minute=0, second=0.0):
        return START + timedelta(days=day, hours=hour, minutes=minute, seconds=second)

    def add(ts, source, event, ip, actor, label="benign", outcome="ok"):
        events.append({
            "ts": ts.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "sourcetype": f"lendstack:{source}", "event": event, "actor_ip": ip,
            "actor_email": actor, "outcome": outcome, "label": label})

    def fail(ts, ip, actor, label="benign"):
        add(ts, "auth", "login.failure", ip, actor, label, "fail")

    def login(ts, ip, actor, label="benign"):
        add(ts, "auth", "login.success", ip, actor, label)

    staff = {t: [f"user{n:02d}@{t}.test" for n in range(1, 26)] for t in TENANTS}
    owner = {t: f"owner@{t}.test" for t in TENANTS}

    # Normal week: people sign in from the office, sometimes after a typo.
    # Day -1 gives every person a known address before the week starts.
    for t in TENANTS:
        for person in staff[t] + [owner[t]]:
            login(at(-1, 9, rng.randrange(60)), OFFICE[t], person)
        for day in range(5):
            for person in staff[t] + [owner[t]]:
                ts = at(day, 8, rng.randrange(120), rng.random() * 60)
                for _ in range(rng.choices([0, 1, 2, 3], [80, 12, 6, 2])[0]):
                    fail(ts, OFFICE[t], person)
                    ts += timedelta(seconds=rng.uniform(5, 25))
                login(ts, OFFICE[t], person)
                if rng.random() < 0.3:
                    add(ts + timedelta(minutes=rng.uniform(2, 50)), "money",
                        "transfer.created", OFFICE[t], person)

    # --- T1110.001, one account and many guesses ---
    for n in range(6):          # guessing that fails
        ts, ip = at(n % 5, 1 + n * 3, 10), f"203.0.113.{20 + n}"
        for i in range(rng.randint(18, 40)):
            fail(ts + timedelta(seconds=i * 3), ip, owner[TENANTS[n % 3]], "attack:bruteforce")
    ts = at(3, 22, 30)          # guessing that works on try 26
    for i in range(25):
        fail(ts + timedelta(seconds=i * 3), "203.0.113.40", "user07@beta-credit.test", "attack:bruteforce")
    login(ts + timedelta(seconds=78), "203.0.113.40", "user07@beta-credit.test", "attack:bruteforce")
    for day in range(7):        # service account retries, then succeeds
        for t in TENANTS:
            ts = at(day, 2, 5)
            for i in range(rng.randint(12, 18)):
                fail(ts + timedelta(seconds=i * 7), OFFICE[t], f"svc@{t}.test")
            login(ts + timedelta(seconds=140), OFFICE[t], f"svc@{t}.test")
    ts = at(2, 14, 1)           # broken password manager, user gives up
    for i in range(11):
        fail(ts + timedelta(seconds=i * 15), OFFICE["acme-lending"], "user03@acme-lending.test")

    # --- T1110.003, many accounts and few guesses ---
    everyone = [p for t in TENANTS for p in staff[t]]
    for n in range(4):          # inside one 10-minute window
        ts = at(n + 1, 3, 11)
        for i, person in enumerate(rng.sample(everyone, 30)):
            fail(ts + timedelta(seconds=i * 8), f"203.0.113.{60 + n}", person, "attack:spray")
    ts = at(5, 3, 18)           # split 14 and 14 across two windows
    for i, person in enumerate(rng.sample(everyone, 28)):
        offset = i * 8 if i < 14 else 125 + (i - 14) * 8
        fail(ts + timedelta(seconds=offset), "203.0.113.70", person, "attack:spray")
    for window in range(6):     # office password sync outage: many retries each
        for person in staff["acme-lending"][:20]:
            for i in range(rng.randint(4, 8)):
                fail(at(1, 13, window * 10 + rng.randrange(9), rng.random() * 60),
                     OFFICE["acme-lending"], person)
    for n in range(2):          # shared Wi-Fi: 18 people, one typo each
        ts = at(3 + n, 10, 1)
        for i, person in enumerate(staff["beta-credit"][:18]):
            fail(ts + timedelta(seconds=i * 6), f"192.0.2.{10 + n}", person)
            login(ts + timedelta(seconds=i * 6 + 20), f"192.0.2.{10 + n}", person)

    # --- T1078, new address and then an action ---
    for n, action in enumerate(["role.changed", "role.changed", "export.requested", "transfers"]):
        ts, ip, actor = at(n + 1, 4, 20), f"203.0.113.{80 + n}", owner[TENANTS[n % 3]]
        login(ts, ip, actor, "attack:valid-account")
        if action == "transfers":
            for i in range(3):
                add(ts + timedelta(minutes=2 + i), "money", "transfer.approved", ip, actor, "attack:valid-account")
        else:
            add(ts + timedelta(minutes=3), "admin", action, ip, actor, "attack:valid-account")
    ts = at(4, 23, 5)           # patient attacker: exports after 40 minutes
    login(ts, "203.0.113.90", owner["gamma-finance"], "attack:valid-account")
    add(ts + timedelta(minutes=40), "admin", "export.requested", "203.0.113.90",
        owner["gamma-finance"], "attack:valid-account")
    for n in range(30):         # home, mobile and hotel sign-ins, routine work
        t = TENANTS[n % 3]
        ts, ip, person = at(n % 5, 17, rng.randrange(60)), f"192.0.2.{100 + n}", staff[t][n % 25]
        login(ts, ip, person)
        add(ts + timedelta(minutes=rng.uniform(3, 45)), "money", "transfer.created", ip, person)
    ts = at(2, 19, 10)          # travelling owner approves a real batch
    login(ts, "192.0.2.200", owner["beta-credit"])
    for i in range(3):
        add(ts + timedelta(minutes=4 + i), "money", "transfer.approved", "192.0.2.200", owner["beta-credit"])

    return sorted(events, key=lambda e: e["ts"])


if __name__ == "__main__":
    for event in build():
        print(json.dumps(event, separators=(",", ":")))
