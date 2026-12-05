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
# The turn the session is on: {"n": <prompts so far>, "turn": <its id>}, rewritten at each prompt,
# read by every call's check for the ledger's `turn_id`.
TURN_FILE = "turn-latest"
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


def _prompt_id(event):
    value = event.get("prompt_id")
    return str(value)[:64] if isinstance(value, (str, int)) and str(value).strip() else None


def start_turn(event):
    """A prompt was submitted: the session's next turn starts. Its id is the event's `prompt_id`
    when the agent sends one, else "p<n>-<tag>", the n-th prompt of the session, the tag made when
    the count starts. The tag keeps a resumed session's turns apart from its earlier ones: the count
    starts again once the session's folder is cleared (at its end, or by the week's prune), and
    "p1" again would merge two requests into one turn. Kept in the session's folder for each call's
    check to read (`session_turn`). Returns the id, or None. Never raises."""
    try:
        folder = session_dir(project_dir(event), event.get("session_id"))
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, TURN_FILE)
        n, tag = 0, None
        try:
            with open(path, encoding="utf-8") as fh:
                saved = json.load(fh)
            n, tag = int(saved.get("n") or 0), saved.get("tag")
        except Exception:
            pass
        if not 0 <= n < 10 ** 6:                 # read from a file the agent can write
            n, tag = 0, None
        # The file sits where the agent can write: only a tag this code could have made is kept.
        if not (isinstance(tag, str) and len(tag) == 6 and all(c in "0123456789abcdef" for c in tag)):
            tag = os.urandom(3).hex()
        turn = _prompt_id(event) or "p%d-%s" % (n + 1, tag)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"n": n + 1, "tag": tag, "turn": turn}, fh)
        os.replace(tmp, path)
        return turn
    except Exception:
        return None


def session_turn(project, event):
    """The turn a call belongs to: the event's own `prompt_id` when it carries one, else the turn
    the session's last prompt started (`start_turn`), else None (no prompt seen in this session,
    as when the hook was installed mid-session). Never raises."""
    own = _prompt_id(event)
    if own:
        return own
    try:
        with open(os.path.join(session_dir(project, event.get("session_id")), TURN_FILE),
                  encoding="utf-8") as fh:
            turn = json.load(fh).get("turn")
        return str(turn)[:64] if turn else None
    except Exception:
        return None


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
        # An object JSON has no form for is measured by its type's name, never by calling its own
        # __str__: the decorator reads a result on its writer thread, where an ORM object's __str__
        # could touch a session the caller is using.
        try:
            text = json.dumps(response, default=_opaque)
        except Exception:
            text = _opaque(response)
    shape = {"ok": bool(ok), "size": len(text), "fields": []}
    if isinstance(response, dict):
        shape.update(field_names(response))
    return shape


def _opaque(value):
    return "<%s>" % type(value).__name__


def field_names(obj):
    """{"fields": [...]} and, when some were left out, {"other_fields": n}, for an object's top-level
    keys. Only a key shaped like a field name is kept (letters, digits and _, at most 40, starting
    with a letter or _, no run of three digits): a map keyed by its data (an email, a ticket's key
    PROJ-123, an order number) would otherwise put that data on the ledger. The rest are counted.
    What it cannot tell from a field name: a map keyed by short words that are data (logins,
    first names, short hex ids), which are kept as names."""
    import re
    names, other = [], 0
    for k in obj:
        k = str(k)
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,39}", k) and not re.search(r"\d{3}", k):
            names.append(k)
        else:
            other += 1
    out = {"fields": sorted(names)[:RESULT_FIELDS_MAX]}
    if other:
        out["other_fields"] = other
    return out


# --- WHICH RECORD A CALL MADE OR CHANGED, AS A KEYED HASH ----------------------------------------
#
# The ledger's `record_link`: an HMAC of each record id the tool returned, keyed with a secret kept
# beside the ledger (`<ledger>.link-key`, covered by the `.agentx.db*` line the SDK already asks
# for), never the id itself. `agentx match` hashes an export's record ids with the same secret and
# joins a call to its record exactly, with argument values off. Here, in the standard-library file,
# because the after-the-call note computes it in a process that never imports the package.
#
# WHICH RETURNED FIELD IS THE RECORD ID: ONE FIELD, NEVER A GUESS AMONG SEVERAL. The declared field
# (the decorator's `record_id=`), else the tool's listed field (RECORD_ID_FIELDS), else the result's
# own `id`, `uuid` or `sid`, else the own id of the one object it wraps under a generic key (`data`,
# `result`, `record`, `item`, `object`). Never a related id (`ticket_id`, `requester_id`), and never
# an object named for a thing (`ticket`, `customer`, `user`): a word of the tool's name was tried,
# and it names a related record as often as the record itself (`close_ticket_for_customer`). Each
# guess beyond these was, in review, a way to put a call on a record it did not make or change. A
# tool whose record id is elsewhere says so with `record_id=` (`"ticket.id"`).
_WRAPPERS = {"data", "result", "record", "item", "object"}
LINK_KEY_SUFFIX = ".link-key"
LINK_FIELDS_MAX = 1
# What an MCP tool result's envelope holds (`result_object`), and the block types MCP defines.
_ENVELOPE_KEYS = {"content", "isError", "structuredContent", "_meta"}
_MCP_BLOCKS = {"text", "image", "audio", "resource", "resource_link"}
LINK_TEXT_MAX = 100000             # characters of a text answer read for a record id
_LINK_HEX = 32                     # 128 bits of the HMAC: plenty to tell records apart
_ID_NAMES = ("id", "uuid", "sid")
# Fields the name guess leaves out, per tool: every word on the left in the tool's name (split at
# `_`, `-`, `.`, `/`, `__` and case changes), then the field. A tool not named here is read by the
# guess alone; a wrong field here costs only a hash that matches nothing.
RECORD_ID_FIELDS = (
    (("jira",), "key"),              # PROJ-123, the id people and exports use
    (("linear",), "identifier"),     # ENG-123
    (("github", "issue"), "number"),
    (("github", "pull"), "number"),
    (("slack",), "ts"),              # a message's id within its channel
)


def _tool_words(tool):
    import re
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(tool or ""))
    return set(w for w in re.split(r"[^A-Za-z0-9]+", text.lower()) if w)


def _id_value(value):
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, str)):
        text = str(value).strip()
        return text if text and len(text) <= 200 else None
    return None



def result_object(response):
    """The object a tool returned, if it returned one: a dict as it is; an MCP result's
    `structuredContent`, or its first text block when that holds a JSON object; a JSON object in a
    string. None otherwise."""
    value = response
    if isinstance(value, dict) and isinstance(value.get("structuredContent"), dict):
        return value["structuredContent"]
    # An MCP result's envelope only: a tool's own record can have a `content` list of its own (a
    # document's paragraphs, a rich-text body whose blocks carry a "type"), and its `id` is the
    # record's. An envelope says so (isError), holds only envelope keys, or holds MCP's own blocks.
    # A dict with an id of its own is a record (a chat message has typed text blocks too).
    if isinstance(value, dict) and isinstance(value.get("content"), list) and (
            "isError" in value or set(value) <= _ENVELOPE_KEYS or (value["content"] and all(
                isinstance(b, dict) and b.get("type") in _MCP_BLOCKS for b in value["content"])
                and _own_id(value) is None)):
        value = value["content"]
    if isinstance(value, list):
        texts = [b.get("text") for b in value if isinstance(b, dict) and b.get("type") == "text"]
        value = texts[0] if texts else None
    if isinstance(value, str):
        text = value.strip()
        # Text past LINK_TEXT_MAX is not read: the decorator reads it on the caller's thread, and a
        # 470 KB answer of many small objects took 3.7 ms to parse. A record a call made or changed
        # comes back in a small answer, not in a listing that size.
        if not text.startswith("{") or len(text) > LINK_TEXT_MAX:
            return None
        try:
            value = json.loads(text)
        except Exception:
            return None
    return value if isinstance(value, dict) else None


def _at(obj, path):
    for part in str(path).split("."):
        if not isinstance(obj, dict) or part not in obj:
            return None
        obj = obj[part]
    return obj


def _own_id(obj):
    """(field, id) for an object's own `id`, `uuid` or `sid` (in that order), or None."""
    for want in _ID_NAMES:
        for name in obj:
            if str(name).lower() == want:
                v = _id_value(obj[name])
                if v:
                    return str(name), v
    return None


def record_ids(response, tool=None, declared=None):
    """[(field, id)] for the one record id in what a tool returned, or []: the declared field, else
    the tool's listed field, else the result's own id, else the own id of the one object it wraps
    under a generic key. One field, never a guess among several (the comment above
    LINK_KEY_SUFFIX says why)."""
    obj = result_object(response)
    if obj is None:
        return []
    if declared:
        v = _id_value(_at(obj, declared))
        return [(str(declared), v)] if v else []
    words = _tool_words(tool)
    for need, field in RECORD_ID_FIELDS:
        if set(need) <= words:
            v = _id_value(_at(obj, field))
            if v:
                return [(field, v)]
    own = _own_id(obj)
    if own:
        return [own]
    # Only a generic wrapper: an object named for a thing (`ticket`, `customer`) may be another
    # record, so it is never guessed; `record_id=` names it.
    wrapped = [(n, obj[n]) for n in obj if isinstance(obj[n], dict) and str(n).lower() in _WRAPPERS]
    wrapped = [(n, _own_id(v)) for n, v in wrapped]
    wrapped = [(n, inner) for n, inner in wrapped if inner]
    if len(wrapped) == 1:
        name, inner = wrapped[0]
        return [("%s.%s" % (name, inner[0]), inner[1])]
    return []


_LINK_KEYS = {}


def link_key(ledger_path, create=True):
    """This ledger's secret for record links, as bytes, made on first use (32 random bytes, hex, in
    `<ledger>.link-key`, readable by its owner only); None when it cannot be read or made. Two
    processes making it at once: one wins, the other reads the winner's. Kept for the process once
    read: a protected call does not read the file each time."""
    path = os.path.abspath(str(ledger_path) + LINK_KEY_SUFFIX)
    if path in _LINK_KEYS:
        return _LINK_KEYS[path]
    for _ in range(2):
        try:
            with open(path, encoding="ascii") as fh:
                text = fh.read().strip()
            if len(text) == 64 and all(c in "0123456789abcdef" for c in text):
                _LINK_KEYS[path] = bytes.fromhex(text)
                return _LINK_KEYS[path]
            return None                         # being written, or not ours: no link this time
        except FileNotFoundError:
            if not create:
                return None
        except Exception:
            return None
        try:
            folder = os.path.dirname(os.path.abspath(path))
            if not os.path.isdir(folder):
                return None
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(os.urandom(32).hex())
        except FileExistsError:
            continue                            # another process made it: read theirs
        except Exception:
            return None
    return None


def link_hash(key, value):
    """The keyed hash of one record id: what the ledger keeps, and what `agentx match` computes
    from an export's id to find it."""
    import hmac
    return hmac.new(key, str(value).strip().encode("utf-8"), hashlib.sha256).hexdigest()[:_LINK_HEX]


def record_link(response, tool, ledger_path, declared=None, ids=None):
    """The ledger's `record_link` for what a tool returned: the keyed hash of its one record id
    (`record_ids`), or None when it named none (or the secret cannot be had). Never the id. `ids` is
    `record_ids`' answer when the caller already has it, so the result is read once. Never raises."""
    try:
        if ids is None:
            ids = record_ids(response, tool, declared)
        if not ids:
            return None
        key = link_key(ledger_path)
        if key is None:
            return None
        hashes = []
        for _, v in ids:
            h = link_hash(key, v)
            if h not in hashes:
                hashes.append(h)
        return ",".join(hashes)
    except Exception:
        return None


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


def ledger_path(project):
    """This project's ledger, as the hook names it (`hook._record`)."""
    ledger = os.environ.get(LEDGER_ENV) or ".agentx.db"
    if not os.path.isabs(ledger):
        ledger = os.path.join(project, ledger)
    return ledger


def values_path(project):
    """The run file beside this project's ledger."""
    return ledger_path(project) + RUNS_SUFFIX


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
    said): written to the run file beside the ledger, only with AGENTX_KEEP_ARG_VALUES=1. A prompt
    starts the session's next turn either way (`start_turn`), so the ledger's calls carry it with
    values off. Each line carries its turn. Prints nothing, so the conversation is unchanged."""
    try:
        event = read_event(stdin or sys.stdin) or {}
        if kind == "goal":
            turn = start_turn(event)
        else:
            turn = session_turn(project_dir(event), event)
        if not keeping_values():
            return 0
        text = event.get("prompt" if kind == "goal" else "last_assistant_message")
        if not isinstance(text, str) or not text.strip():
            return 0
        entry = {"kind": kind, "time": datetime.now(timezone.utc).isoformat(),
                 "session": str(event.get("session_id") or ""), "text": _cut(text)}
        if event.get("prompt_id"):
            entry["prompt_id"] = str(event["prompt_id"])
        if turn:
            entry["turn"] = turn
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
    entry = {"session": str(event.get("session_id") or ""), "call": str(call_id),
             "shape": result_shape(response, ok)}
    # The record the call made or changed, as its keyed hash only: this file waits in the
    # project's folder until the check writes it onto the row, so the id itself never lands here.
    link = record_link(response, event.get("tool_name"), ledger_path(project_dir(event))) if ok else None
    if link:
        entry["link"] = link
    _append(os.path.join(folder, RESULTS_FILE), entry)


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
