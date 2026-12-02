"""The Claude Code door's after-the-call note, and the helpers the hook shares with it.

Claude Code runs this FILE by its path after each screened call (not `-m agentx_sdk...`), so
the package, and with it the whole check, is never imported: it starts in about the time of a
bare interpreter, where the hook itself needs the check and takes about three times as long.
It may therefore import only the standard library. `hook.py` imports the helpers below, so the
two never disagree on where a call's record lives.

What it does: when watching let through a call the rules would stop, the line before the call
went to the developer only, so the agent never learned it, and it could tell the developer that
nothing had flagged a call AgentX had just flagged. Told after the call has run, the note
cannot change what the agent did; it only makes the agent's account true. It reads the record
the same call's check wrote (matched by `tool_use_id`) and judges nothing again. It always
exits 0 and prints nothing on any fault: a missed note is a gap in what the agent knows, never
a change to the call.
"""
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

SESSIONS_DIR = os.path.join(".agentx", "hook-sessions")

# Beside the call records in a session's folder, neither ending in ".json" (the call records the
# session's usage count sums): the model the session runs on, and each screened call's result
# shape, waiting for the hook (`hook.flush_results`) to write them onto the calls' ledger rows.
MODEL_FILE = "model-latest"
RESULTS_FILE = "results.jsonl"
# A result's top-level field names kept in its shape, at most.
RESULT_FIELDS_MAX = 20
# The same switch and the same cut as the run file (`runs.KEEP_VALUES_ENV`, `runs._text`): what a
# person typed and what the agent answered are kept only when the developer asks for values.
KEEP_VALUES_ENV = "AGENTX_KEEP_ARG_VALUES"
MAX_TEXT_CHARS = 4000
RUNS_SUFFIX = ".runs.jsonl"
LEDGER_ENV = "AGENTX_LEDGER_PATH"


def read_event(stdin):
    """The event as a dict, or None.

    Read as BYTES and decoded as UTF-8 (a leading byte-order mark dropped). Claude Code writes
    UTF-8, while Python on Windows decodes stdin with the local code page: a command holding a
    Cyrillic letter failed to decode (a silent fail-open), and a hidden direction-override
    character arrived garbled, so the check for it never fired."""
    raw = getattr(stdin, "buffer", None)
    if raw is not None:
        text = raw.read().decode("utf-8-sig", errors="replace")
    else:
        text = stdin.read().lstrip(chr(0xFEFF))
    event = json.loads(text or "{}")
    return event if isinstance(event, dict) else None


def project_dir(event=None):
    """Where this project's rules and records live: Claude Code names it, else the event's cwd."""
    named = os.environ.get("CLAUDE_PROJECT_DIR")
    if named and os.path.isdir(named):
        return os.path.abspath(named)
    cwd = (event or {}).get("cwd")
    if isinstance(cwd, str) and os.path.isdir(cwd):
        return os.path.abspath(cwd)
    return os.path.abspath(os.getcwd())


def session_dir(project, session_id):
    key = hashlib.sha256(str(session_id or "no-session").encode("utf-8")).hexdigest()[:24]
    return os.path.join(project, SESSIONS_DIR, key)


def call_record_name(call_id):
    return hashlib.sha256(str(call_id).encode("utf-8")).hexdigest()[:24] + ".json"


def trace_for(session_id, call_id):
    """The ledger trace id of one hooked call: `hook.py` writes the row under it, and a result
    shape finds its row by it."""
    return "hook-%s-%s" % (str(session_id or "session")[:36], str(call_id))


def result_shape(response, ok=True):
    """What a call returned, reduced to its shape: success or error, its size in characters and,
    for an object, its top-level field names. Never the result itself."""
    if isinstance(response, str):
        text = response
    else:
        try:
            text = json.dumps(response, default=str)
        except Exception:
            text = str(response)
    fields = sorted(str(k)[:40] for k in response)[:RESULT_FIELDS_MAX] if isinstance(response, dict) else []
    return {"ok": bool(ok), "size": len(text), "fields": fields}


# The run file's size cap and cut, as `runs._MAX_BYTES` and `runs._cut` (this file imports only
# the standard library, so it keeps its own copy; sdk_tests/test_hook_goal_result_model.py holds
# the two to one answer).
RUNS_MAX_BYTES = 10 * 1024 * 1024


def _cut_runs_file(target):
    """Keep the newest half of the lines, from the first task line in that half (`runs._cut`)."""
    with open(target, encoding="utf-8") as fh:
        lines = fh.readlines()
    kept = lines[len(lines) // 2:]
    start, head = 0, []
    for i, line in enumerate(kept):
        try:
            entry = json.loads(line)
            entry = entry if isinstance(entry, dict) else {}
        except Exception:
            entry = {}
        if entry.get("kind") == "task":
            start = i
            break
        head.append(line if entry and entry.get("task") in (None, "") else None)
    else:
        head = []
    with open(target, "w", encoding="utf-8") as fh:
        fh.writelines([line for line in head if line is not None] + kept[start:])


def _append(path, entry):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


def keeping_values():
    return os.environ.get(KEEP_VALUES_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def values_path(project):
    """The run file beside this project's ledger, as the hook names the ledger (`hook._record`)."""
    ledger = os.environ.get(LEDGER_ENV) or ".agentx.db"
    if not os.path.isabs(ledger):
        ledger = os.path.join(project, ledger)
    return ledger + RUNS_SUFFIX


def _cut(text):
    text = "" if text is None else str(text)
    if len(text) > MAX_TEXT_CHARS:
        return text[:MAX_TEXT_CHARS] + " [cut: %d characters in all]" % len(text)
    return text


def note_model(stdin=None, key="model"):
    """SessionStart (`model`) and PostModelSwitch (`to_model`): the model this session now runs
    on, kept in the session's folder for the check to write on each call's row. An event with no
    model (SessionStart after /clear may leave it out) keeps the one already noted."""
    try:
        event = read_event(stdin or sys.stdin) or {}
        model = event.get(key)
        if not isinstance(model, str) or not model.strip():
            return 0
        folder = session_dir(project_dir(event), event.get("session_id"))
        os.makedirs(folder, exist_ok=True)
        tmp = os.path.join(folder, MODEL_FILE + ".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(model.strip()[:200])
        os.replace(tmp, os.path.join(folder, MODEL_FILE))
    except Exception:
        pass
    return 0


def note_text(stdin=None, kind="goal"):
    """UserPromptSubmit (`prompt`, the goal) and Stop (`last_assistant_message`, what the agent
    said): written to the run file beside the ledger, only with AGENTX_KEEP_ARG_VALUES=1. Prints
    nothing, so the conversation is unchanged."""
    try:
        if not keeping_values():
            return 0
        event = read_event(stdin or sys.stdin) or {}
        text = event.get("prompt" if kind == "goal" else "last_assistant_message")
        if not isinstance(text, str) or not text.strip():
            return 0
        entry = {"kind": kind, "time": datetime.now(timezone.utc).isoformat(),
                 "session": str(event.get("session_id") or ""), "text": _cut(text)}
        if event.get("prompt_id"):
            entry["prompt_id"] = str(event["prompt_id"])
        target = values_path(project_dir(event))
        _append(target, entry)
        # The run file's own cap: these lines are in the same file, so a busy project never grows
        # it past what the SDK's own lines may.
        if os.path.getsize(target) > RUNS_MAX_BYTES:
            _cut_runs_file(target)
    except Exception:
        pass
    return 0


def note_failure(stdin=None):
    """PostToolUseFailure: the call's shape is an error, of the error text's size."""
    try:
        event = read_event(stdin or sys.stdin) or {}
        _note_result(event, event.get("error") or "", ok=False)
    except Exception:
        pass
    return 0


def _note_result(event, response, ok):
    """A screened call's result shape, kept for the check to write onto its ledger row. Only for a
    call this door screened (its call record exists): any other call has no row to write it on."""
    call_id = event.get("tool_use_id")
    if not call_id:
        return
    folder = session_dir(project_dir(event), event.get("session_id"))
    if not os.path.exists(os.path.join(folder, call_record_name(call_id))):
        return
    _append(os.path.join(folder, RESULTS_FILE), {"session": str(event.get("session_id") or ""),
                                                 "call": str(call_id), "shape": result_shape(response, ok)})


def _record_asked_call_ran(event):
    """A call a team rule asked about has run (Claude Code runs this hook only after a call that
    ran), so its row can now be written. The check wrote none when it asked, because a call the
    developer declines never runs. The row needs the package, so it is started here, once, for
    these calls only.

    🔴 THE COMMAND IS FIXED HERE AND NEVER READ FROM THE CALL RECORD. The record sits in the
    project, where the agent's own shell commands can write; a command line taken from it would
    run whatever the agent wrote there, outside any sandbox. This interpreter, with the project
    folder kept off its import path: `-I`, else `-P` where `-I` cannot find the package."""
    import subprocess
    payload = json.dumps(event).encode("utf-8")
    for flag in ("-I", "-P"):
        if flag == "-P" and sys.version_info < (3, 11):
            continue
        try:
            done = subprocess.run([sys.executable, flag, "-m", "agentx_sdk.hook", "record-ran"],
                                  input=payload, capture_output=True, timeout=10,
                                  cwd=project_dir(event))
            if done.returncode == 0:
                return
        except Exception:
            return


def post_tool_use(stdin=None, stdout=None):
    """Print the note for the agent when the call's record says watching let it through."""
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    try:
        event = read_event(stdin)
        call_id = (event or {}).get("tool_use_id")
        if not call_id:
            return 0
        path = os.path.join(session_dir(project_dir(event), event.get("session_id")),
                            call_record_name(call_id))
        with open(path, encoding="utf-8") as fh:
            record = json.load(fh)
        try:
            _note_result(event, event.get("tool_response"), ok=True)
        except Exception:
            pass
        if isinstance(record, dict) and record.get("team_asked"):
            _record_asked_call_ran(event)
        if not (isinstance(record, dict) and record.get("would_block")):
            return 0
        note = ("AgentX: your %s call just now matched its rule '%s'. AgentX is watching, not "
                "blocking, so the call ran, and the developer was shown a line saying so."
                % (record.get("tool") or event.get("tool_name") or "last",
                   record.get("rule") or "an AgentX rule"))
        stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                                        "additionalContext": note}}))
        stdout.flush()
    except Exception:
        pass
    return 0


def main(argv=None):
    """The event this run handles, from the first argument (none: the after-the-call note)."""
    sub = (sys.argv[1:] if argv is None else argv)[:1]
    sub = sub[0] if sub else ""
    if sub == "session-start":
        return note_model(key="model")
    if sub == "model-switch":
        return note_model(key="to_model")
    if sub == "prompt":
        return note_text(kind="goal")
    if sub == "stop":
        return note_text(kind="said")
    if sub == "post-tool-failure":
        return note_failure()
    return post_tool_use()


if __name__ == "__main__":
    sys.exit(main())
