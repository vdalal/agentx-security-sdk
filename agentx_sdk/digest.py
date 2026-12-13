"""`agentx digest`: what each agent did that a person should hear about, since the last digest, sent
to a URL (a Slack incoming webhook takes it as it is).

    agentx digest                      print the digest of the last 24 hours; nothing is sent
    agentx digest --to https://...     send it, and note it; the next one starts where this one ended
    agentx digest --gateway --to URL   your gateway's record (every agent on your key) instead

Per agent, since the last digest sent to that URL (the last 24 hours for the first): the calls
stopped, the calls held for a person, the calls that would have been stopped while watching (they
ran), and from this machine's record also what is new (a tool, a site, a bigger amount than the
agent's normal, from `baseline`) and a model it now runs on. Never an argument value: agent,
tool, site (any label that looks like a secret withheld, as the evidence file does) and model
names, counts, and amounts by their power of ten ("in the thousands").

With a key, a hold is told the moment it happens (the hosted email, or the gateway's hold webhook);
this is the daily view, the place a stop is told, and without a key the only place a hold is. Nothing runs on its own: schedule it (cron, Task Scheduler). Each digest sent is noted
in the record (`digests_sent`, chained like the calls), so the evidence file can say who was told
what, and when. A record that could not be read is never sent as "nothing happened": the digest
says it could not be read, and the next one starts from the same place.
"""
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone

USAGE = (
    "usage: agentx digest [--to URL] [--gateway] [--json]\n"
    "\n"
    "  With no --to, prints the digest of the last 24 hours and sends nothing.\n"
    "  --to URL    Send it to an https:// URL that takes a POST (a Slack\n"
    "              incoming webhook takes it as it is). Each digest covers the\n"
    "              calls since the last one sent to that URL. Run it daily.\n"
    "  --gateway   Your gateway's record (every agent on your key; needs\n"
    "              AGENTX_API_KEY), not this machine's.\n"
    "  --json      Print what would be sent, as JSON.\n")

FIRST_WINDOW = 24 * 3600
MAX_AGENTS_IN_TEXT = 20
LOCAL, GATEWAY = "local", "gateway"


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def _when(ts, slack=False, utc=False):
    """A time a person reads, in their own zone. In Slack, its date token, which each reader sees
    in their own time (the UTC time is the text shown where the token is not read); in the
    terminal, this machine's time with its offset, "YYYY-MM-DD 09:00 (UTC-05:00)"."""
    if utc or slack:
        plain = datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        return "<!date^%d^{date_num} {time}|%s>" % (int(ts), plain) if slack else plain
    local = datetime.fromtimestamp(ts).astimezone()
    off = local.strftime("%z")
    zone = "UTC" if off in ("+0000", "-0000", "") else "UTC%s:%s" % (off[:3], off[3:])
    return "%s (%s)" % (local.strftime("%Y-%m-%d %H:%M"), zone)


def _epoch(text):
    """Epoch seconds from the gateway's ISO time, or None."""
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def dest_id(url):
    """Where a digest went, kept without the URL: the first 12 hex of its sha256. A webhook URL is
    its own secret and has the entropy of one, so the hash says nothing about it."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:12]


def _host(url):
    from urllib.parse import urlparse
    return urlparse(url).hostname or "a URL"


def _plural(n, word, many=None):
    return "%d %s" % (n, word if n == 1 else (many or word + "s"))


# --- what happened --------------------------------------------------------------------------------

def _agent_entry(agent):
    return {"agent": agent, "calls": 0, "stopped": 0, "held": 0, "flagged": 0, "stopped_tools": [],
            "held_tools": [], "flagged_tools": [], "new": [], "enough_history": None,
            "model_now": None, "model_before": None}


def _new_things(path, since, now):
    """{agent: (enough_history, [finding])} for what is new since `since`, or None when unreadable.
    The normal is every call on record before `since`: what was new before the last digest was
    told then, and is part of the normal now."""
    from . import baseline
    from .evidence import evidence_host
    found = baseline.find_unfamiliar(path, now=now, since=since)
    if not found.get("readable", True):
        return None
    out = {}
    for a in found.get("agents") or []:
        new = []
        for f in a.get("findings") or []:
            # First seen after the count: the next digest, which starts at `now`, tells it; told
            # here too, it was told twice.
            if f.get("first") is not None and f["first"] >= now:
                continue
            item = {"kind": f["kind"], "tool": f.get("tool") or "", "calls": f.get("calls") or 0,
                    "first": _iso(f["first"])}
            if f["kind"] == baseline.KIND_NEW_HOST:
                item["site"] = evidence_host(f.get("detail") or "")
            elif f["kind"] == baseline.KIND_BIGGER:
                item["amounts"], item["before"] = f.get("detail"), f.get("before")
            new.append(item)
        out[a["agent"]] = (a.get("enough_history"), new)
    return out


def _model_changes(path, since, now=None):
    """{agent: (model now, model before)} for an agent that started on a model since `since`, and
    before `now` (the next digest starts there), after running on another before it."""
    from . import db
    ours = set(db.OUR_AGENT_IDS)
    by_agent = {}
    for m in db.models_seen(path):
        if m["agent"] in ours:
            continue
        by_agent.setdefault(m["agent"], []).append(m)
    out = {}
    for agent, models in by_agent.items():
        before = [m for m in models if m["first"] < since]
        after = [m for m in models if m["first"] >= since and (now is None or m["first"] < now)
                 and m["model"] not in {b["model"] for b in before}]
        if before and after:
            now_m = max(after, key=lambda m: m["last"])["model"]
            was = max(before, key=lambda m: m["last"])["model"]
            out[agent] = (now_m, was)
    return out


def build_local(since, now=None, path=None):
    """The digest of this machine's record since `since`. `could_not_read` names what was not
    read; "calls" there means the digest cannot speak for anything."""
    from . import db
    now = time.time() if now is None else now
    p = path or db.DB_PATH
    doc = {"event": "agentx_digest", "record": LOCAL, "since": _iso(since), "until": _iso(now),
           "agents": [], "could_not_read": [], "complete": True}
    counts = db.digest_counts(since, p, until=now)
    if counts is None:
        doc["could_not_read"].append("calls")
        return doc
    new = _new_things(p, since, now)
    if new is None:
        doc["could_not_read"].append("new")
        new = {}
    models = _model_changes(p, since, now)
    # A record that began after the window did (set aside as unreadable, or deleted, and started
    # again) cannot speak for the time before it: said, never shown as a quiet start.
    # The SDK sets an unreadable ledger aside as <name>.bak and starts the new one at the next call,
    # so right after, there may be no ledger at all: the copy beside it is what says so.
    started = db.record_started(p)
    if started is None and os.path.exists(p):
        started = now       # a ledger with no journal and no call yet (one just started again)
    folder = os.path.dirname(os.path.abspath(p))
    aside = sorted(f for f in os.listdir(folder)
                   if f.startswith(os.path.basename(p) + ".") and f.endswith(".bak")) if os.path.isdir(folder) else []
    if started is not None and started > since:
        doc["record_started"] = _iso(started)
    if aside and (started is None or started > since):
        doc["record_set_aside"] = aside[-1]
    agents = {}
    for agent, c in counts.items():
        e = agents.setdefault(agent, _agent_entry(agent))
        e.update({k: c[k] for k in ("calls", "stopped", "held", "flagged", "stopped_tools", "held_tools",
                                    "flagged_tools")})
    for agent, (enough, items) in new.items():
        e = agents.setdefault(agent, _agent_entry(agent))
        e["enough_history"], e["new"] = enough, items
    for agent, (now_m, was) in models.items():
        e = agents.setdefault(agent, _agent_entry(agent))
        e["model_now"], e["model_before"] = now_m, was
    doc["agents"] = [agents[a] for a in sorted(agents)]
    return doc


def build_gateway(since, api_key, gateway_url, now=None):
    """The digest of your gateway's record since `since`, from its evidence file. Stops, holds and
    calls flagged while watching only: what is new is read from the record on the agent's machine."""
    from .record_fingerprint import _gateway_evidence
    now = time.time() if now is None else now
    doc = {"event": "agentx_digest", "record": GATEWAY, "since": _iso(since), "until": _iso(now),
           "agents": [], "could_not_read": [], "complete": True}
    ev, why = _gateway_evidence(api_key, gateway_url)
    if why:
        doc["could_not_read"].append("calls")
        doc["reason"] = why
        return doc
    unread = set(ev.get("could_not_read") or [])
    if "stopped_or_held_calls" in unread or ev.get("stopped_or_held_calls") is None:
        doc["could_not_read"].append("calls")
        return doc
    agents = {}
    tools = {}

    def take(rows, kind):
        rows = rows or []
        dated = [(r, _epoch(r.get("time"))) for r in rows]
        # The file lists the newest few hundred: when the oldest one listed is still inside the
        # window, there may be more the file does not list, so the counts are "at least".
        if len(rows) >= 500 and dated and all(t is not None and t >= since for _r, t in dated):
            doc["complete"] = False
        for r, t in dated:
            if t is None or t < since or t >= now:      # the next digest starts at `now`
                continue
            agent = r.get("agent") or ""
            e = agents.setdefault(agent, _agent_entry(agent))
            k = kind if kind else ("held" if r.get("verdict") == "ESCALATED" else "stopped")
            e[k] += 1
            if r.get("tool"):
                per = tools.setdefault((agent, k), {})
                per[r["tool"]] = per.get(r["tool"], 0) + 1

    take(ev.get("stopped_or_held_calls"), None)
    if "ran_while_watching" in unread or ev.get("ran_while_watching") is None:
        doc["could_not_read"].append("flagged")
    else:
        take(ev.get("ran_while_watching"), "flagged")
    for (agent, k), counts in tools.items():
        agents[agent][k + "_tools"] = [t for t, _n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:3]]
    for e in agents.values():
        e["calls"] = None       # the gateway's file does not count every call per window
    doc["agents"] = [agents[a] for a in sorted(agents)]
    return doc


# --- the words ------------------------------------------------------------------------------------

def _new_words(item):
    if item["kind"] == "new_tool":
        return "tool %s" % item["tool"]
    if item["kind"] == "new_host":
        return "site %s (by %s)" % (item.get("site"), item["tool"])
    return "%s amounts in %s (before: %s)" % (item["tool"], item.get("amounts"), item.get("before"))


def _counted(n, tools, words):
    """'1 stopped (drop_table)': a kind's count with that kind's own tools."""
    return "%d %s%s" % (n, words, " (%s)" % ", ".join(tools) if tools else "")


def items(doc):
    """How many things the digest names: each stop, hold, flagged call, new thing and model change."""
    n = 0
    for e in doc["agents"]:
        n += e["stopped"] + e["held"] + e["flagged"] + len(e["new"]) + (1 if e["model_now"] else 0)
    return n


def totals(doc):
    """{"stopped", "held", "flagged", "new", "models"} summed over the agents."""
    out = {"stopped": 0, "held": 0, "flagged": 0, "new": 0, "models": 0}
    for e in doc["agents"]:
        for k in ("stopped", "held", "flagged"):
            out[k] += e[k]
        out["new"] += len(e["new"])
        out["models"] += 1 if e["model_now"] else 0
    return out


def text(doc, slack=True):
    """The digest as one message: Slack's `text` (`slack`), or plain for the terminal."""
    warn = ":warning:" if slack else "⚠️ "
    where = "this machine's record" if doc["record"] == LOCAL else "your gateway's record"
    since = _epoch(doc["since"])
    head = "%s, %s, since %s" % ("*AgentX digest*" if slack else "AgentX digest", where,
                                 _when(since, slack=slack))
    if "calls" in doc["could_not_read"]:
        why = doc.get("reason") or "the record could not be read"
        return ("%s\n%s This digest cannot say what happened: %s. The next one covers the same "
                "time again." % (head, warn, why))
    lines = [head]
    aside = (" The earlier record could not be read and was set aside as %s." % doc["record_set_aside"]
             if doc.get("record_set_aside") else "")
    if doc.get("record_started"):
        lines.append("%s This machine's record starts %s: nothing before that is in this digest.%s"
                     % (warn, _when(_epoch(doc["record_started"]), slack=slack), aside))
    elif aside:
        lines.append("%s%s This digest covers only the calls recorded since." % (warn, aside))
    shown = [e for e in doc["agents"]
             if e["stopped"] or e["held"] or e["flagged"] or e["new"] or e["model_now"]]
    quiet = [e for e in doc["agents"] if e not in shown]
    for e in shown[:MAX_AGENTS_IN_TEXT]:
        calls = "" if e["calls"] is None else ", %s" % _plural(e["calls"], "call")
        lines.append("• %s%s:" % (e["agent"] or "(no agent name)", calls))
        # The session summary's words: caught and stopped, caught while watching.
        if e["stopped"]:
            lines.append("    " + _counted(e["stopped"], e["stopped_tools"], "caught and stopped"))
        if e["held"]:
            lines.append("    " + _counted(e["held"], e["held_tools"], "held for a person"))
        if e["flagged"]:
            lines.append("    " + _counted(e["flagged"], e["flagged_tools"],
                                           "caught while watching, and ran"))
        if e["new"]:
            lines.append("    New: " + "; ".join(_new_words(i) for i in e["new"][:5])
                         + ("; and %d more" % (len(e["new"]) - 5) if len(e["new"]) > 5 else ""))
        if e["model_now"]:
            lines.append("    Model: now %s (before: %s)" % (e["model_now"], e["model_before"]))
    if len(shown) > MAX_AGENTS_IN_TEXT:
        lines.append("• and %s more with something to tell." % _plural(len(shown) - MAX_AGENTS_IN_TEXT, "agent"))
    if quiet:
        lines.append("• Nothing caught or held for %s: %s." % (
            _plural(len(quiet), "other agent") if shown else _plural(len(quiet), "agent"),
            ", ".join(e["agent"] or "(no agent name)" for e in quiet[:10])
            + (" and %d more" % (len(quiet) - 10) if len(quiet) > 10 else "")))
    if not doc["agents"]:
        lines.append("No calls recorded in this time.")
    if any("[withheld]" in (i.get("site") or "") for e in shown[:MAX_AGENTS_IN_TEXT] for i in e["new"][:5]):
        lines.append("[withheld]: part of that site's name looked like a token, so it is not shown here.")
    if doc["record"] == LOCAL:
        from .baseline import MIN_CALLS_FOR_BASELINE
        young = [e for e in doc["agents"] if e["enough_history"] is False]
        if young:
            lines.append("Too new to say what is unusual for: %s (fewer than %d calls before)."
                         % (", ".join(e["agent"] or "(no agent name)" for e in young[:10]),
                            MIN_CALLS_FOR_BASELINE))
        if "new" in doc["could_not_read"]:
            lines.append("%s What is new could not be read this time." % warn)
    if "flagged" in doc["could_not_read"]:
        lines.append("%s The calls caught while watching could not be read this time." % warn)
    if not doc["complete"]:
        lines.append("These are the newest 500 of their kind; there may be more.")
    lines.append("Details: %s" % (("agentx audit, on that machine" if slack else "agentx audit")
                                  if doc["record"] == LOCAL else "agentx evidence --gateway"))
    return "\n".join(lines)


def _for_terminal(block, width=75):
    """Each line wrapped at the house width, a wrapped line hanging under its own text. Slack wraps
    its own, so only the terminal copy is wrapped."""
    import textwrap
    out = []
    for line in block.split("\n"):
        lead = len(line) - len(line.lstrip(" "))
        hang = " " * (lead + (2 if line.lstrip().startswith(("•", "⚠️", "🚨", "❌")) else 0))
        out.extend(textwrap.wrap(line, width, subsequent_indent=hang, break_on_hyphens=False,
                                 break_long_words=False) or [""])
    return "\n".join(out)


# --- sending --------------------------------------------------------------------------------------

def _send(url, doc):
    """None when the URL took it, else the reason in words. Never the exception's text: it can carry
    the URL, and a webhook's secret."""
    try:
        import requests
        body = dict(doc)
        body["text"] = text(doc)
        res = requests.post(url, json=body, timeout=20.0)
    except Exception:
        return "it could not be reached"
    return None if 200 <= res.status_code < 300 else "the URL answered %d" % res.status_code


def _schedule_hint(gateway):
    from .record_fingerprint import schedule_hint
    return schedule_hint("send one", "digest%s --to <your URL>" % (" --gateway" if gateway else ""))


def main(args, api_key="", gateway_url="", now=None):
    from . import db
    from .record_fingerprint import _url_allowed, _value
    args = list(args or [])
    if any(a in ("-h", "--help", "help") for a in args):
        print(USAGE)
        return 0
    unknown = [a for a in args if a.startswith("--") and a not in ("--to", "--gateway", "--json")]
    if unknown:
        print("agentx digest: unknown option.\n\n" + USAGE, file=sys.stderr)
        return 2
    url = _value(args, "--to")
    if url is None:
        print("agentx digest: --to needs a URL.\n\n" + USAGE, file=sys.stderr)
        return 2
    if url and not _url_allowed(url):
        print("agentx digest: the URL must start with https:// (http only to localhost).", file=sys.stderr)
        return 2
    gateway = "--gateway" in args
    if gateway and not api_key:
        print(_for_terminal("⚠️  --gateway reads your gateway's record with your AgentX key, and there "
                            "is no AGENTX_API_KEY here."))
        return 1
    record = GATEWAY if gateway else LOCAL
    now = time.time() if now is None else now
    last = db.last_digest_at(record, dest_id(url)) if url else None
    since = last if last is not None else now - FIRST_WINDOW
    doc = build_gateway(since, api_key, gateway_url, now) if gateway else build_local(since, now)
    unread = "calls" in doc["could_not_read"]
    if "--json" in args and not url:
        body = dict(doc)
        body["text"] = text(doc)
        print(json.dumps(body, indent=2, ensure_ascii=False))
        return 2 if unread else 0
    if not url:
        print(_for_terminal(text(doc, slack=False)))
        print("\nNothing was sent. To send it: agentx digest%s --to <your webhook URL>"
              % (" --gateway" if gateway else ""))
        return 2 if unread else 0
    why = _send(url, doc)
    shown = "%s (a URL)" % _host(url)
    if why:
        print(_for_terminal("❌ The digest was not sent to %s: %s. The next one covers the same time."
                            % (shown, why)))
        return 1
    if unread:
        print(_for_terminal("⚠️  Sent to %s, saying the record could not be read: %s. The next one "
                            "covers the same time again."
                            % (shown, doc.get("reason") or "see agentx audit --record")))
        return 2
    t = totals(doc)
    db.record_digest(record, _host(url), dest_id(url), items(doc), since, at=now)
    said = [(t["stopped"], "caught and stopped"), (t["held"], "held"),
            (t["flagged"], "caught while watching")]
    if record == LOCAL:
        said.append((t["new"] + t["models"], "new"))
    said = ["%d %s" % (n, w) for n, w in said if n]
    print(_for_terminal("Sent the digest to %s, covering since %s: %s." % (
        shown, _when(since), ", ".join(said) if said else "nothing caught, held or new")))
    print("The next one to this URL starts here.")
    if last is None:
        print(_schedule_hint(gateway))
    return 0
