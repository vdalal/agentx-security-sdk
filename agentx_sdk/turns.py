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
        if kind in ("task", "reply") and e.get("run"):
            # The SDK's: its turn is the run, in whatever session (`db`'s `turn_id`).
            key = ("*", str(e["run"]))
        elif kind in ("goal", "said") and e.get("turn"):
            key = (str(e.get("session") or ""), str(e["turn"]))
        else:
            continue
        slot = out.setdefault(key, {})
        if kind in ("task", "goal"):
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
                       else "what it said (no agentx_sdk.reply() for it)")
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
                       "the reasoning (kept only when passed to reply() with %s=1)" % KEEP_VALUES_ENV)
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


def read(db_path, include_ours=False):
    """(turns, calls in no turn): each turn from `db.turns_seen` with its "has" and "missing"
    lists. Never raises."""
    from . import db
    try:
        turns, loose = db.turns_seen(db_path, include_ours=include_ours)
        lines = _run_lines(db_path) if turns else {}
        for t in turns:
            t["has"], t["missing"] = elements(t, lines)
        return turns, loose
    except Exception:
        return [], 0
