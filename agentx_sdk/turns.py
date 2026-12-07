"""Turns: one request the agent worked on, the calls it made for it, and what the record holds for
it, said element by element, with each missing element said as missing and why.

The six elements of a turn: the request, the model's reasoning, what the agent said at the end, the
calls, what each call returned, and what the system's own record shows. The ledger holds the calls
and their results (`db.turns_seen`); the run file beside it holds the request, the reasoning and
the reply (`runs.py` for the SDK, `_hook_note` for the coding-agent hooks). The sixth is
`agentx match`'s, against an export, so no turn here claims it.

Read by `agentx audit` (the TURNS section) and the evidence file. Never inferred: an element that is
not in either file is missing, with the reason the door gives.
"""
import os

KEEP_VALUES_ENV = "AGENTX_KEEP_ARG_VALUES"


def _plural(n, word, many=None):
    return "%d %s" % (n, word if n == 1 else (many or word + "s"))


def _run_lines(db_path):
    """{(session, turn): {"request", "said", "reasoning"}} from the run file beside the ledger."""
    from . import runs
    out = {}
    path = str(db_path) + runs._SUFFIX
    if not os.path.exists(path):
        return out
    try:
        entries = runs.read(path)
    except Exception:
        return out
    for e in entries:
        kind = e.get("kind")
        if kind in ("task", "reply", "end") and e.get("run"):
            # The SDK's: its turn is the run, in whatever session (`db`'s `turn_id`).
            key = ("*", str(e["run"]))
        elif kind in ("goal", "said") and e.get("turn"):
            key = (str(e.get("session") or ""), str(e["turn"]))
        else:
            continue
        slot = out.setdefault(key, {})
        if kind == "end":
            # `turn()`'s block raised: the turn ended with no reply. The error's type only.
            if isinstance(e.get("error"), str) and e["error"].strip():
                slot["error"] = e["error"].strip()[:100]
        elif kind in ("task", "goal"):
            slot["request"] = True
        else:
            slot["said"] = True
            if kind == "reply" and isinstance(e.get("reasoning"), str) and e["reasoning"].strip():
                slot["reasoning"] = True
    return out


def elements(turn, lines):
    """(has, missing) for one turn from `db.turns_seen`: two lists of phrases, each missing one
    with the reason the door gives. `lines` is `_run_lines`'s answer."""
    hook = turn["door"] == "hook"
    found = lines.get((turn["session"], turn["turn"])) or lines.get(("*", turn["turn"])) or {}
    has, missing = [], []
    if found.get("request"):
        has.append("the request")
    if found.get("said"):
        has.append("what it said")
    if not found.get("request") and not found.get("said"):
        missing.append("the request and what it said (kept only with %s=1)" % KEEP_VALUES_ENV
                       if hook else "the request and what it said (no longer on record)")
    elif not found.get("request"):
        missing.append("the request (no longer on record)")
    elif not found.get("said"):
        missing.append("what it said (the agent had not stopped)" if hook
                       else "what it said (the turn ended on an error: %s)" % found["error"]
                       if found.get("error") else "what it said (no turn.reply() for it)")
    # The calls are counted in the turn's lead, so they are not listed again here.
    if turn["results"]:
        errors = turn.get("errors") or 0
        # A failed call's result is still a result, and the turn says it was an error.
        has.append(_plural(turn["results"], "result") + (
            "" if not errors else (" (an error)" if turn["results"] == 1 else
                                   " (%d of them errors)" % errors if errors > 1 else " (1 of them an error)")))
    if found.get("reasoning"):
        has.append("the reasoning")
    else:
        missing.append("the reasoning (the coding agent sends none)" if hook else
                       "the reasoning (kept only when passed to turn.reply() with %s=1)" % KEEP_VALUES_ENV)
    if turn["not_run"]:
        missing.append("%s (%s)" % (_plural(turn["not_run"], "result"),
                                    "a call stopped before it ran" if turn["not_run"] == 1
                                    else "calls stopped before they ran"))
    if turn["no_result"]:
        # A coding agent's result is written at its next call or when the session ends, and only
        # when the agent reports one (a call declined at its own prompt reports none): said as both.
        missing.append("%s (%s)" % (_plural(turn["no_result"], "result"),
                                    "none recorded: written at the next call or when the session "
                                    "ends, when the coding agent reports one" if hook else "none recorded"))
    return has, missing


# What AgentX itself saw: rules_for_agent() handed the text to your code (whether your code put it in
# the agent's prompt is yours to know), or a stop showed it to the agent.
_ROUTE_WORDS = {"system_prompt": "through rules_for_agent()", "stop": "in a stop",
                "instructions": "in the instructions file", "session_message": "in a message"}


def told_for(turn, exposure):
    """The team rules the agent was told in this turn, from `db.read_rule_exposure`'s rows with
    this turn's id, oldest first: dicts (rule, version, route, how_known, at, when). `when` says
    whether it came BEFORE the turn's first call or DURING the turn:
      "this turn"           before it, at the start of this turn (`rules_for_agent()` in its task);
      "during this turn"    after its first call: a stop is always that, since it answers a call.
    So the stop a rule gives the call that broke it never reads as told before it.

    🔴 THIS TURN ONLY. A session can span requests and agents (a server that
    started one at boot, a plain loop), so a row from an earlier turn of the session was credited to
    another request's turn, or another agent's: "had been told" of rules it never saw. A row with no
    turn (told outside any task) is credited to none. Never guessed."""
    out = []
    first = turn.get("first")
    for e in exposure:
        if not (e.get("turn_id") and e["turn_id"] == turn["turn"]):
            continue
        ts = e.get("timestamp")
        before = (e["route"] != "stop" and ts is not None and first is not None and ts <= first)
        out.append({"rule": e["rule_id"], "version": e.get("rule_version"), "route": e["route"],
                    "how_known": e["how_known"], "at": ts,
                    "when": "this turn" if before else "during this turn"})
    return out


def _told_phrase(told, current):
    """"the rules it had been told: 3 through rules_for_agent() at the start of this turn, 1 in a
    stop during this turn, after its first call", with how many have changed or gone since.
    `current` is {rule id: version} for the rules in force now, or None when they cannot be
    compared (then nothing is said about change)."""
    order = ["this turn", "during this turn"]
    when_words = {"this turn": "at the start of this turn",
                  "during this turn": "during this turn, after its first call"}
    groups = {}
    for t in told:
        groups.setdefault((t["route"], t["when"]), set()).add(t["rule"])
    parts = ["%d %s %s" % (len(ids), _ROUTE_WORDS.get(route, route), when_words[when])
             for (route, when), ids in sorted(groups.items(), key=lambda kv: (
                 order.index(kv[0][1]), kv[0][0]))]
    phrase = "the rules it had been told: " + ", ".join(parts)
    if current is not None:
        latest = {}
        for t in told:
            latest[t["rule"]] = t["version"]
        gone = sum(1 for rid in latest if rid not in current)
        changed = sum(1 for rid, v in latest.items() if rid in current and v and current[rid] != v)
        notes = []
        if changed:
            notes.append("%s changed since" % ("1 has" if changed == 1 else "%d have" % changed))
        if gone:
            notes.append("%s no longer a rule" % ("1 is" if gone == 1 else "%d are" % gone))
        if notes:
            phrase += " (%s)" % ", ".join(notes)
    return phrase


def _current_rules():
    """({rule id: version} for this project's active team rules, whether any is active), or
    (None, ...) when they cannot be compared with what the agent was told: the file cannot be
    read, or an AgentX key is set. With a key the agent is told the gateway's copy and gateway
    stops name the gateway's versions, so the file is not what it was told: comparing the two
    said "has changed since" whenever they differed. Never raises."""
    from . import team_rules
    from .envfile import resolve_api_key
    try:
        rules = [r for r in team_rules.read_team_rules() if r.get("active", True)]
    except Exception:
        return None, False
    if resolve_api_key():
        return None, bool(rules)
    return {r["id"]: team_rules.rule_version(r) for r in rules}, bool(rules)


def read(db_path, include_ours=False):
    """(turns, calls in no turn): each turn from `db.turns_seen` with its "has" and "missing"
    lists, and `told`, the team rules the agent was told in the turn, each said as before its
    first call or during it (`told_for`). Never raises."""
    from . import db
    try:
        turns, loose = db.turns_seen(db_path, include_ours=include_ours)
        lines = _run_lines(db_path) if turns else {}
        exposure = db.read_rule_exposure(db_path) if turns else []
        current, any_rule = _current_rules() if turns else (None, False)
        for t in turns:
            t["has"], t["missing"] = elements(t, lines)
            t["told"] = told_for(t, exposure)
            if t["told"]:
                t["has"].append(_told_phrase(t["told"], current))
            elif any_rule:
                # Said only where the project has a team rule: without one there was nothing to tell.
                t["missing"].append(
                    "the rules it was told (none recorded: the hook records a rule when it stops "
                    "a call)" if t["door"] == "hook" else
                    # Only what is known: rules_for_agent() may have run where this turn's session
                    # cannot see it, or its write may have failed.
                    "the rules it was told (none recorded for this turn)")
        return turns, loose
    except Exception:
        return [], 0
