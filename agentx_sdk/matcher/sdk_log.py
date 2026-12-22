"""The SDK's own record as `agentx match`'s tasks and log: `agentx match --from-sdk --records FILE`.

Reads the run file beside the ledger (`agentx_sdk/runs.py`): each `agentx_sdk.turn()` is a task,
the protected calls that ran inside it are its run, and its `turn.reply()` is what the agent said
(files written by `task()` and `reply()`, removed in 0.6.3, read the same way). A call is matched to a record by its argument values, so the values must have been kept
(AGENTX_KEEP_ARG_VALUES=1 where the agent ran); a task with a call recorded without them is left
out and counted, never guessed at.
"""
from . import core
from .adapters import InputError
from ..runs import WITHHELD

# How an argument of a call recorded without its values is shown: by name, its value not kept. One
# word, so the report's wrapping never splits it across two lines.
NOT_KEPT = "[unrecorded]"

KEEP_VALUES_HINT = ("Set AGENTX_KEEP_ARG_VALUES=1 where the agent runs, run it again, then run this "
                    "command again.")
# What a request runs inside, in both SDKs' words: the run file may be either's.
TASK_CALL = "turn() (agentx_sdk.turn() in Python, turn() from @agentx-core/security-sdk in TypeScript)"


def _known(value):
    """False for a value the run file did not keep whole: "[withheld]", or a value cut short ("...
    [cut: N characters in all]"). Compared with a record, either would read as the call asking for
    something else."""
    if value == WITHHELD:
        return False
    return not (isinstance(value, str) and value.endswith(" characters in all]") and " [cut: " in value)


def _raised_text(value):
    """What a call raised, as words, or None when it raised nothing. The SDK writes the error's
    name; a run file written another way may hold true, an object, or an empty value here."""
    if value is None or value is False:
        return None
    if value is True:
        return "an error"
    if isinstance(value, dict):
        for key in ("type", "name", "error", "message"):
            if isinstance(value.get(key), str) and value[key].strip():
                return value[key].strip()
        return "an error" if value else None
    if isinstance(value, (list, tuple)):
        return "an error" if value else None
    text = str(value).strip()
    return text or None


def read(file_path):
    """(tasks, runs, notes) from the run file at `file_path`. Raises InputError when there is
    nothing to check."""
    from .. import runs as runs_module
    import os
    if not os.path.exists(file_path):
        raise InputError("%s: no record of tasks here. The agent writes it when it runs each request "
                         "inside %s, with turn.reply() at the end; set AGENTX_KEEP_ARG_VALUES=1 so its "
                         "calls can be compared with your records." % (file_path, TASK_CALL))
    entries = runs_module.read(file_path)
    # The secret the agent hashed its records' ids with (`record_link`), beside the ledger this
    # run file sits beside. Never made here: with none, no link can be read.
    from .._hook_note import link_key
    ledger = file_path[:-len(runs_module._SUFFIX)] if file_path.endswith(runs_module._SUFFIX) else None
    key = link_key(ledger, create=False) if ledger else None
    utc = core.parse_offset("UTC")
    tasks, order = {}, []
    groups = {}             # run id -> {"task", "time", "calls", "reply", "no_values"}
    read_backs = {"confirmed": 0, "not_confirmed": 0, "could_not_check": 0}

    def group(entry):
        task_id = entry.get("task")
        task_id = str(task_id) if task_id not in (None, "") else None
        # Each turn is its own run (its "run" id), so a task id used twice is two runs. A line
        # written before runs had ids falls back to its task id, and a call made with no task (values
        # kept, no task running) to its trace.
        if entry.get("run"):
            rid = "%s/%s" % (task_id, entry["run"]) if task_id else "run-%s" % entry["run"]
        elif task_id:
            rid = task_id
        else:
            rid = "trace-%s" % str(entry.get("trace") or "none")[:8]
        if rid not in groups:
            groups[rid] = {"rid": rid, "task": task_id, "time": core.parse_time(entry.get("time"), utc),
                           "calls": [], "reply": "", "no_values": 0, "started": False}
            order.append(rid)
        return groups[rid]

    for e in entries:
        kind = e.get("kind")
        if kind == "task" and e.get("task") not in (None, ""):
            tid = str(e["task"])
            by = e.get("by") if isinstance(e.get("by"), str) and e.get("by").strip() else None
            if tid not in tasks:
                tasks[tid] = core.Task(tid, core.parse_time(e.get("time"), utc), e.get("text") or "", e, by=by)
            else:
                tasks[tid].text = e.get("text") or tasks[tid].text      # the latest words for one id
                tasks[tid].by = by or tasks[tid].by
            g = group(e)
            g["started"] = True
            # This turn's own request: a conversation passes one id for every message, so the
            # task under that id holds only the latest words, and a finding about an earlier turn
            # must be shown beside what that turn was asked.
            g["own"] = core.Task(tid, core.parse_time(e.get("time"), utc), e.get("text") or "", e, by=by)
            g["time"] = core.parse_time(e.get("time"), utc)
            g["clock_assumed"] = core.clock_assumed(e.get("time"), False)
        elif kind == "call" and e.get("tool"):
            g = group(e)
            link = e.get("link") if isinstance(e.get("link"), str) and e.get("link") else None
            if not isinstance(e.get("args"), dict):
                if not (link and key):
                    g["no_values"] += 1
                    continue
                # No values, but the record the tool returned, by its keyed hash: the call is
                # placed on its record exactly, and with nothing to compare it is listed as unsure.
                g["by_link_only"] = g.get("by_link_only", 0) + 1
            args = e["args"] if isinstance(e.get("args"), dict) else {}
            # A withheld or cut value is left out, so it is never compared: the call is matched by
            # what was kept, or, with nothing to match by, listed as unsure.
            kept = {k: v for k, v in args.items() if _known(v)}
            g["unknown_values"] = g.get("unknown_values", 0) + len(args) - len(kept)
            call = core.Call(e["tool"], kept, core.parse_time(e.get("time"), utc))
            call.link, call.link_key = (link, key) if link and key else (None, None)
            call.clock_assumed = core.clock_assumed(e.get("time"), False)   # the SDK writes UTC; a hand-made line may not
            call.unknown_args = {str(k): v for k, v in args.items() if not _known(v)}
            # Recorded without its values: its arguments are shown by name as not kept, so the
            # report never reads as a call made with none, and never says nothing in them matched.
            call.values_not_kept = not isinstance(e.get("args"), dict)
            if call.values_not_kept:
                names = e.get("arg_names") if isinstance(e.get("arg_names"), list) else []
                call.unknown_args = {str(n): NOT_KEPT for n in names}
            call.read_back = e.get("read_back")
            call.raised = _raised_text(e.get("raised"))
            call.effect = e.get("effect") if e.get("effect") in runs_module.EFFECTS else None
            call.agent = e.get("agent") if isinstance(e.get("agent"), str) and e.get("agent") else None
            g["calls"].append(call)
        elif kind == "reply":
            g = group(e)
            g["reply"] = e.get("text") or ""
            g["reasoning"] = e.get("reasoning") if isinstance(e.get("reasoning"), str) else ""

    runs, dropped_tasks, dropped_calls, headless = [], 0, 0, 0
    dropped_ids, kept_ids = set(), set()
    for rid in order:
        g = groups[rid]
        if g["no_values"]:
            # Half a run would read as a claim with no call behind it: leave the whole task out.
            dropped_tasks += 1
            dropped_calls += g["no_values"]
            if g["task"]:
                dropped_ids.add(g["task"])
            continue
        if g["task"] and not g["started"]:
            # Its task line is not in the file (written by an older SDK, or the file was cut): its
            # calls without its start would be checked against nothing it was asked.
            headless += 1
            continue
        if not g["calls"] and not g["reply"]:
            # A turn's request and nothing after it: a task with no run (list 5), never an empty claim.
            continue
        if g["task"]:
            kept_ids.add(g["task"])
        # A run with no task id is the SDK's calls between tasks (each gap its own run): no task's
        # run, so never linked to one by time.
        runs.append(core.Run(rid, g["task"], g["time"], g["calls"], g["reply"], {"from": "sdk"},
                             untasked=not g["task"]))
        runs[-1].clock_assumed = g.get("clock_assumed", False)
        runs[-1].reasoning = g.get("reasoning") or ""
        runs[-1].own_task = g.get("own")
    for tid in dropped_ids - kept_ids:
        tasks.pop(tid, None)

    if not runs and dropped_tasks:
        raise InputError("%s: the calls here were recorded without their argument values, so none can be "
                         "matched to a record. %s" % (file_path, KEEP_VALUES_HINT))
    if not runs and not tasks:
        raise InputError("%s: no task was recorded here yet. The agent writes one when it runs a "
                         "request inside %s." % (file_path, TASK_CALL))
    for run in runs:
        for call in run.calls:
            if getattr(call, "read_back", None) in read_backs:
                read_backs[call.read_back] += 1
    notes = []
    if dropped_tasks:
        notes.append("%d %s left out: %d of %s calls %s recorded without argument values, and a call "
                     "without them cannot be matched to a record. %s"
                     % (dropped_tasks, "task was" if dropped_tasks == 1 else "tasks were", dropped_calls,
                        "its" if dropped_tasks == 1 else "their", "was" if dropped_calls == 1 else "were",
                        KEEP_VALUES_HINT))
    unknown = sum(groups[run.id].get("unknown_values", 0) for run in runs if run.id in groups)
    if unknown:
        notes.append("%d argument %s withheld or cut short in the run file, so %s not compared with "
                     "the records. A call with one is never taken for a repeat of another, and with "
                     "nothing else to name its record it is listed as unsure."
                     % (unknown, "value was" if unknown == 1 else "values were",
                        "it was" if unknown == 1 else "they were"))
    by_link = sum(groups[run.id].get("by_link_only", 0) for run in runs if run.id in groups)
    if by_link:
        # The setting is named once: the note on left-out tasks, when there is one, already says it.
        notes.append(("%d %s recorded without argument values, so what %s changed cannot be compared: "
                      "%s looked for in the records by the record id %s tool returned, and listed "
                      "as unsure.%s")
                     % (by_link, "call was" if by_link == 1 else "calls were",
                        "it" if by_link == 1 else "they", "it is" if by_link == 1 else "each is",
                        "its", "" if dropped_tasks else " " + KEEP_VALUES_HINT))
    if headless:
        notes.append("%d %s left out: %s start (the request line turn() writes) is not in the file, so %s calls cannot "
                     "be checked against what was asked."
                     % (headless, "run was" if headless == 1 else "runs were",
                        "its" if headless == 1 else "their", "its" if headless == 1 else "their"))
    raised = sum(1 for run in runs for call in run.calls if getattr(call, "raised", None))
    if raised:
        notes.append("%d of these calls raised an error after the tool started, so %s work may or may "
                     "not have landed. An item about such a call, or about another try of the same "
                     "call, names the error. A call that raised, with no record and no try of it that "
                     "went through, is listed as unsure, not under \"Said it was done\"."
                     % (raised, "its" if raised == 1 else "their"))
    if any(read_backs.values()):
        parts = ["%d confirmed" % read_backs["confirmed"]]
        if read_backs["not_confirmed"]:
            parts.append("%d not confirmed" % read_backs["not_confirmed"])
        if read_backs["could_not_check"]:
            parts.append("%d where the read-back itself failed" % read_backs["could_not_check"])
        notes.append("verify= read back %d of these calls: %s." % (sum(read_backs.values()), ", ".join(parts)))
    task_list = [tasks[t] for t in sorted(tasks, key=lambda t: (tasks[t].time is None, tasks[t].time, t))] \
        if tasks else None
    return task_list, runs, notes
