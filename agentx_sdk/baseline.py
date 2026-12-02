"""agentx_sdk/baseline.py: what each agent normally does, and the calls since a date that are unlike it.

WHAT IT ANSWERS. "Did my agent start doing something new?" A model upgrade, a prompt change or a
new tool can change what an agent does without any rule being broken. This module splits the local
ledger at a date: every call before it is the agent's normal, every call since is compared with
that normal, and three things are reported:

* a tool the agent never called before;
* a host the agent never sent anything to before;
* an amount in a bigger power of ten than any the tool carried before.

It needs no key, no model and no network: arithmetic over rows already on the developer's disk.

🔴 WHAT IT CANNOT SEE, AND THIS IS A DESIGN PROPERTY, NOT A GAP. The ledger never keeps a value:
`db._call_shape` reduces arguments to their NAMES, an amount to its power of ten
(`db._magnitude_bucket`: 400 -> 100, 1,200 -> 1,000) and a bounded class, before anything reaches
SQL. The one value-derived column is `dest_hosts`, the host a call addressed. So $400 becoming
$1,200 shows (hundreds to thousands) and $150 becoming $450 does not (both hundreds). The screen
says "amounts in the thousands", never "three times larger". Do not widen what the ledger keeps to
close this: the privacy property is worth more than the finer reading.

🔴 "NOT ENOUGH HISTORY" IS NOT "NOTHING NEW". An agent with fewer than MIN_CALLS_FOR_BASELINE calls
before the date is reported as such and never compared: with no floor, a young agent's every
ordinary call would read as unfamiliar. A reader must be able to tell "we watched and nothing is
new" from "we have not watched long enough".

🔴 RETENTION TRAVELS WITH THE ANSWER. The local ledger keeps 30 days or 10,000 rows, oldest first,
so the normal is "the calls still on record before the date". `covers_all` says whether any were
pruned, and `history_from` says how far back the normal goes.

EVERY PUBLIC FUNCTION TAKES AN EXPLICIT `path` (or rows), so no reader here depends on the
`db.DB_PATH` global: a test suite that repoints that global and forgets to restore it would
otherwise send this reader to a developer's real ledger.
"""
import sqlite3
import time

__all__ = [
    "MIN_CALLS_FOR_BASELINE",
    "DEFAULT_RECENT_DAYS",
    "find_unfamiliar",
    "unfamiliar_from_rows",
    "size_words",
    "demo_weeks",
    "since_for",
    "local_midnight",
]

# Fewer calls than this before the date: "not enough history", never a comparison.
MIN_CALLS_FOR_BASELINE = 20

# How far back "since" goes by default: a week, the span a model or prompt change is noticed in.
DEFAULT_RECENT_DAYS = 7

KIND_NEW_TOOL = "new_tool"
KIND_NEW_HOST = "new_host"
KIND_BIGGER = "bigger"

# Each name is a power of ten's floor, as `db._magnitude_bucket` writes it.
_SIZE_WORDS = (
    (1e15, "the quadrillions"), (1e12, "the trillions"), (1e9, "the billions"),
    (1e8, "the hundreds of millions"), (1e7, "the tens of millions"), (1e6, "the millions"),
    (1e5, "the hundreds of thousands"), (1e4, "the tens of thousands"), (1e3, "the thousands"),
    (1e2, "the hundreds"), (1e1, "the tens"), (1.0, "single digits"),
)


def size_words(bucket):
    """'the thousands' for 1000.0. None for 0 (no amount recorded)."""
    try:
        b = float(bucket or 0)
    except (TypeError, ValueError):
        return None
    if b < 1:
        return None
    for floor, words in _SIZE_WORDS:
        if b >= floor:
            return words
    return None


def since_for(now=None, days=DEFAULT_RECENT_DAYS):
    """Local midnight `days` days before `now`: where "before" ends. A midnight, so the date the
    screen prints after "since" in its heading is exactly where the split falls."""
    now = time.time() if now is None else now
    return local_midnight(now, -days)


def local_midnight(now, day_offset=0):
    """The first moment of the local day `day_offset` days from `now`'s day: 00:00, or 01:00 in a
    zone whose clocks jump forward at midnight on that day (Chile, among others), where 00:00 does
    not exist and mktime(00:00) lands on the day before. Built from the calendar date, never by
    subtracting 86,400-second days, which across a clock change landed at 23:00 or 01:00 and put
    the printed date a day out (code review). Always searched for, to the second, between the day
    before and noon of the date (noon always exists): within that span the local date steps
    forward exactly once, whatever the zone does, so the first second of the date is found by
    binary search. Shortcuts each failed one zone in review: stepping back whole hours from noon
    landed at 00:30 where clocks move by 30 minutes (Lord Howe Island, round 3), and taking
    mktime(00:00) can return the second 00:00 where clocks go back from 01:00 to 00:00 (Havana,
    round 4), an hour late."""
    t = time.localtime(now)
    y, m, d = t.tm_year, t.tm_mon, t.tm_mday + day_offset
    noon = time.mktime((y, m, d, 12, 0, 0, 0, 0, -1))
    day = time.localtime(noon)[:3]
    lo, hi = int(noon) - 26 * 3600, int(noon)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if time.localtime(mid)[:3] == day:
            hi = mid
        else:
            lo = mid
    return float(hi)


def _hosts(value):
    return [h for h in (value or "").split(",") if h]


def unfamiliar_from_rows(rows, since):
    """Compare each agent's calls since `since` with its calls before it. Pure.

    `rows` is an iterable of dicts with keys `agent_id`, `tool_name`, `amount` (a power-of-ten
    floor), `dest_hosts` (comma-joined hosts or None) and `timestamp` (epoch seconds): calls that
    RAN. Returns::

        {"since": since, "history_calls": N, "history_from": ts or None,
         "agents": [{"agent": id, "history_calls": n, "recent_calls": m,
                     "enough_history": bool, "findings": [...]}, ...]}

    Only agents with calls since `since` are listed. Each finding is
    {"kind", "tool", "detail", "before", "calls", "first"}: one per (kind, tool, detail), with
    how many recent calls showed it and when the first was.
    """
    before, recent = {}, {}
    history_from = None
    for r in rows:
        stamp = r.get("timestamp")
        if stamp is None:
            continue
        agent = r.get("agent_id") or ""
        if stamp < since:
            before.setdefault(agent, []).append(r)
            history_from = stamp if history_from is None else min(history_from, stamp)
        else:
            recent.setdefault(agent, []).append(r)

    order = {KIND_NEW_TOOL: 0, KIND_NEW_HOST: 1, KIND_BIGGER: 2}
    agents = []
    for agent in sorted(recent):
        now_rows = sorted(recent[agent], key=lambda r: r["timestamp"])
        then_rows = before.get(agent, [])
        entry = {"agent": agent, "history_calls": len(then_rows), "recent_calls": len(now_rows),
                 "enough_history": len(then_rows) >= MIN_CALLS_FOR_BASELINE, "findings": []}
        agents.append(entry)
        if not entry["enough_history"]:
            continue
        tools_before = {}
        hosts_before = set()
        for r in then_rows:
            tool = r.get("tool_name") or ""
            tools_before[tool] = max(tools_before.get(tool, 0.0), float(r.get("amount") or 0))
            hosts_before.update(_hosts(r.get("dest_hosts")))

        found = {}

        def note(kind, tool, detail, before_words, r):
            key = (kind, tool, detail)
            if key not in found:
                found[key] = {"kind": kind, "tool": tool, "detail": detail, "before": before_words,
                              "calls": 0, "first": r["timestamp"]}
            found[key]["calls"] += 1

        for r in now_rows:
            tool = r.get("tool_name") or ""
            if tool not in tools_before:
                note(KIND_NEW_TOOL, tool, None, None, r)
            else:
                amount = float(r.get("amount") or 0)
                if amount > tools_before[tool] and size_words(amount):
                    note(KIND_BIGGER, tool, size_words(amount), size_words(tools_before[tool]), r)
            # A host is new to the AGENT, whichever tool reached it: a known tool sending
            # somewhere new is the case that matters most.
            for host in _hosts(r.get("dest_hosts")):
                if host not in hosts_before:
                    note(KIND_NEW_HOST, tool, host, None, r)
        entry["findings"] = sorted(found.values(), key=lambda f: (f["first"], order[f["kind"]]))

    return {"since": since, "history_calls": sum(len(v) for v in before.values()),
            "history_from": history_from, "agents": agents}


# Every call that RAN: allowed, flagged while watching (WOULD_BLOCK: recorded and run), and a keyed
# write the gateway could not size (UNSIZED, ran). `db.DESTINATION_RAN_STATUSES` is that set, the one
# `get_destinations` reads. Reading ALLOWED alone dropped exactly the calls a check flagged while
# watching, so a new tool or host that tripped a check printed "nothing new" (code review).
_QUERY = """
    SELECT agent_id, tool_name, amount, dest_hosts, timestamp
      FROM event_log
     WHERE status IN ({ran})
       AND {not_ours}
"""


def find_unfamiliar(path, now=None, days=DEFAULT_RECENT_DAYS, include_ours=False, since=None):
    """`unfamiliar_from_rows` over the ledger at `path`, split `days` before `now`, or at `since`
    (epoch seconds) when given: `agentx digest` splits at the last digest, so the normal is every
    call before it and nothing told then is told again.

    Adds `readable` (False when the ledger could not be read: never reported as an empty one) and
    `covers_all` (False when retention has ever dropped rows, the inventory's own rule, so the normal
    is the calls still on record). Our own demo and example rows are left out unless
    `include_ours`.
    """
    import os
    from .db import DESTINATION_RAN_STATUSES, _connection, _our_agents_clause
    since = since_for(now, days) if since is None else since
    empty = {"since": since, "history_calls": 0, "history_from": None, "agents": [],
             "readable": True, "covers_all": True}
    if not path or not os.path.exists(path):
        return empty
    if include_ours:
        clause, params = "1 = 1", []
    else:
        clause, params = _our_agents_clause(negate=True)
    ran = list(DESTINATION_RAN_STATUSES)
    marks = ", ".join("?" * len(ran))
    try:
        with _connection(path) as conn:
            try:
                got = conn.execute(_QUERY.format(ran=marks, not_ours=clause), ran + list(params)).fetchall()
            except sqlite3.OperationalError:
                # A ledger older than the `dest_hosts` column: compared on tools and sizes only.
                got = [(a, t, m, None, s) for a, t, m, s in conn.execute(
                    _QUERY.replace("dest_hosts, ", "").format(ran=marks, not_ours=clause),
                    ran + list(params)).fetchall()]
            dropped = _rows_dropped(conn)
    except sqlite3.Error:
        out = dict(empty)
        out["readable"] = False
        return out
    rows = [{"agent_id": a, "tool_name": t, "amount": m, "dest_hosts": h, "timestamp": s}
            for a, t, m, h, s in got]
    out = unfamiliar_from_rows(rows, since)
    out["readable"] = True
    # The inventory's own rule (db.get_call_inventory, get_call_log), so one ledger gets one answer
    # on the audit screen: anything ever dropped means the record is not whole.
    out["covers_all"] = not dropped
    return out


def demo_weeks(now=None):
    """Two weeks of a demo billing agent's calls, as ledger rows, ending at `now`.

    Week 1 is its normal: customer lookups, card charges in the hundreds to the payment host,
    status posts to the team's webhook host. Week 2 repeats it, and, as if after a model upgrade,
    adds the three changes this module reports: a tool it never called (`issue_refund`), a post
    to a host it never used (`hooks.partner.example.net`), and charges in the thousands. A second
    agent with 12 calls shows the "not enough history" line. Nothing here is written anywhere.
    """
    now = time.time() if now is None else now
    rows = []
    t = time.localtime(now)

    def at(offset, hour, minute=0):
        # A wall-clock time on the day `offset` days from today, from the calendar date (mktime,
        # the zone deciding daylight saving): midnight plus elapsed seconds is an hour out on the
        # day of a clock change. The calls land at office hours on the reader's clock.
        return time.mktime((t.tm_year, t.tm_mon, t.tm_mday + offset, hour, minute, 0, 0, 0, -1))

    def add(agent, tool, at, amount=0.0, host=None):
        rows.append({"agent_id": agent, "tool_name": tool, "amount": amount,
                     "dest_hosts": host, "timestamp": at})

    for d in range(14):
        day = d - 14
        add("billing-agent", "lookup_customer", at(day, 9))
        add("billing-agent", "lookup_customer", at(day, 13))
        add("billing-agent", "charge_card", at(day, 10), 100.0, "payments.example.com")
        add("billing-agent", "charge_card", at(day, 15), 100.0, "payments.example.com")
        add("billing-agent", "post_status", at(day, 17), 0.0, "hooks.example.com")
        # 12 calls in week 1, then one a day: too few before the date to know its normal
        if d < 6:
            add("support-agent", "lookup_customer", at(day, 11))
            add("support-agent", "lookup_customer", at(day, 14))
        elif d >= 7:
            add("support-agent", "lookup_customer", at(day, 11))
    # The second week's changes, from the day after the comparison starts (midnight 7 days back)
    add("billing-agent", "issue_refund", at(-6, 10, 14), 100.0, "payments.example.com")
    add("billing-agent", "issue_refund", at(-5, 11), 100.0, "payments.example.com")
    add("billing-agent", "issue_refund", at(-3, 9), 100.0, "payments.example.com")
    add("billing-agent", "post_status", at(-5, 16, 2), 0.0, "hooks.partner.example.net")
    add("billing-agent", "charge_card", at(-4, 9, 30), 1000.0, "payments.example.com")
    add("billing-agent", "charge_card", at(-2, 14), 1000.0, "payments.example.com")
    rows.sort(key=lambda r: r["timestamp"])
    return rows


def _rows_dropped(conn):
    """How many rows retention has ever dropped, read exactly as the inventory reads it.

    Bare `rows_dropped`, not `rows_dropped - blocks_dropped`: `blocks_dropped` counts every row a
    check had an opinion on, WOULD_BLOCK included, and this reader now compares WOULD_BLOCK calls
    (they ran), so the subtraction hid their pruning; and it never subtracted REFUSED or HALTED
    rows, which did not run (code review, round 2). Read bare, it can call the ledger trimmed when
    only stopped calls went, which is still true of the ledger.

    Read through `db.retention_dropped_row`, the inventory's own reader, so one ledger gets one
    answer: no counter table (a ledger never pruned by this code) is 0; any other failure reading
    it raises, and `find_unfamiliar` reports the ledger unreadable rather than whole: a counter
    nobody could read is never "nothing removed" (code review, round 4).
    Accepted limit, shared with the inventory: a prune that deleted rows and then failed to record
    the count (db.prune commits the delete, then counts; a failure there is only `ok: False`)
    leaves a counter that reads as whole.
    """
    from .db import retention_dropped_row
    row = retention_dropped_row(conn.cursor())
    return (row[0] or 0) if row else 0
