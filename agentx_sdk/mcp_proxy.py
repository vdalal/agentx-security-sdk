"""
agentx_sdk/mcp_proxy.py — the ``agentx-mcp`` zero-code MCP-server wedge.

A transparent stdio JSON-RPC proxy. It wraps a real MCP server as a child process
and relays the protocol verbatim in BOTH directions, intercepting only
``tools/call`` requests. Each tool call is flattened and run through the SAME
keyless Layer-0 shield the ``@agentx_protect`` decorator uses
(``decorators.evaluate_call_keyless`` — the single shared detector, fed by the
single shared ``decorators._coerce_arg_value`` flattener, so the two paths can
never drift). A blocked call is NOT forwarded to the real server; instead the
proxy answers the client with an MCP ``CallToolResult`` carrying ``isError: true``
and a coaching message, so the calling model reads the block and self-corrects.
The run survives — that is the whole point versus a hard 403.

Keyless by design: no gateway, no API key, no third-party dependency, stdlib only
(so it stays Python >= 3.8 and language-agnostic about the server it wraps).

Wire it in one line in ``mcp.json`` (wrap the real server command)::

    "command": "agentx-mcp",
    "args": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/data"]

STDOUT IS THE SACRED JSON-RPC CHANNEL. This module writes ONLY protocol messages
there, through a single lock-guarded writer; every diagnostic goes to stderr.
``main()`` aliases ``sys.stdout`` to stderr so no stray ``print`` (ours or the
SDK's) can corrupt the stream.

Known v1 scope: stdio transport only (the dominant Claude Code / Cursor case); the
keyless shield only (gateway-backed Recover over MCP is a planned follow-up).

Known limitations (deliberate for v1):
  * Child-death teardown relies on the host. When the wrapped server dies the relay
    closes the client stream (stdout EOF); a well-behaved MCP host (Claude Code /
    Cursor) then closes the proxy's stdin and we exit. A host that ignores stdout EOF
    while idle could leave the proxy parked on its stdin read with a dead child.
  * Batch requests are screened SAFELY (no blocked call is ever forwarded), but the
    response framing for a partially-blocked batch is not strict-JSON-RPC-batch
    conformant. JSON-RPC batching was removed in MCP 2025-06-18, so this only touches a
    legacy batch client.
  * The single writer lock is held across the blocking stdout write, so a host that
    stalls reading the proxy's stdout applies backpressure to both the relay and the
    block responses. That is correct (a stalled host stalls the proxy) but head-of-line.
"""
import hashlib
import json
import os
import subprocess
import sys
import threading
import uuid

# Importing the decorator module gives us the shared keyless detector + value
# flattener + breaker ceiling + block-category recorder, so the proxy and the decorator
# can't drift. CRITICAL: that import also runs agentx_sdk import-time code (e.g.
# db.init_db's one-time legacy-schema migration notice) that may PRINT to stdout, which
# for THIS process is the sacred JSON-RPC channel, and the import runs before main() can
# alias stdout. Redirect stdout to stderr just for the duration of the import (a LOCAL
# save/restore, not a global alias, so importing this module under pytest leaves stdout
# untouched) so no import-time print can corrupt the stream.
_real_stdout = sys.stdout
sys.stdout = sys.stderr
try:
    from agentx_sdk.decorators import (
        MCP_POSTURE_ENV_LINE,
        _BLOCK_CATEGORY_VOCAB,
        _abstract_call,
        _apply_org_override,
        _call_signature,
        _delivered_coaching,
        _is_narrower,
        _coerce_arg_value,
        row_cap_for_arguments,
        reversibility_for_arguments,
        _max_cognitive_turns,
        # _scope / _target_action read as unused HERE — the module body calls neither directly,
        # only _abstract_call does, from decorators. They are re-exported on purpose: the MCP
        # classifier tests drive them as `mp._scope(...)` / `mp._target_action(...)`, which is the
        # right surface for them (the behaviour under test is MCP harvest classification, even
        # though the code now lives one module down). Removing them as "dead" breaks 20 tests.
        _scope,
        _target_action,
        _note_block_category,
        _note_own_agent_block,
        _resolve_enforcement,
        evaluate_call_keyless,
        _schema_declared_args,
        _remember_table_copy,
        AgentXPolicyLoadError,
        # Read the load error through the ACCESSOR, never a by-value global import: it is
        # re-evaluated per call (so a fixed file un-bricks without a restart) and it is the
        # single home both surfaces share.
        current_policy_load_error,
        _policy_load_posture,
        # ONE operator message, not two. A near-verbatim copy lived here, in a module whose
        # own docstring says the point is that the two paths "can never drift" -- so the next
        # wording/env-var change would have silently updated one surface and staled the other.
        _policy_load_error_message,
    )
    # Bound at module load, under the same stdout guard, so the atexit _protection_report
    # never does a shutdown-time `from agentx_sdk import pulse` (import machinery can be
    # torn down at interpreter exit).
    from agentx_sdk import pulse
    # The local flight-recorder ledger (the SAME SQLite store the decorator writes and
    # `agentx status` reads), so a real MCP catch shows up in `agentx status` — not just
    # the streak. Best-effort at the call sites; gated on session_stats["_ledger"] so the
    # routing-core unit tests (which build a bare session_stats) never touch the ledger.
    # P-112's novelty reader is bound HERE for the same reason `pulse` is, one comment up:
    # _protection_report runs at shutdown and a `from agentx_sdk import db` down there would
    # be a shutdown-time import. The functions resolve db.DB_PATH from their own module
    # globals when CALLED, so binding the names early does not freeze the path that
    # _point_stores_at_mcp_home repoints at the per-user MCP ledger.
    from agentx_sdk.db import (init_db, log_intercept, log_self_correction, record_call,
                               record_result_shapes, WOULD_BLOCK_STATUS, REFUSED_STATUS, HALTED_STATUS,
                               read_novelty, advance_watermark, format_novelty_item, top_novelty,
                               current_call_shape, _call_shape, _dest_hosts_value,
                               _dest_domains_value, WATERMARK_SESSION,
                               record_mcp_roster, record_held_keys,
                               MCP_DRIFT_POLICY_NAME, MCP_DRIFT_DISPLAY_NAME,
                               MCP_POISON_POLICY_NAME, MCP_POISON_DISPLAY_NAME,
                               MCP_HELD_CALL_POLICY_NAME, SERVER_EVENT_STATUS)
finally:
    sys.stdout = _real_stdout

_USAGE = (
    "usage: agentx-mcp <command> [args...]\n"
    "\n"
    # 🔴 SAYS WATCH FIRST: a fresh wrap records and stops nothing. This line used to open with
    # "the destructive ones are stopped", which is true only after the env line below.
    "Puts AgentX in front of an MCP server. Every tool call is checked first. Out of\n"
    "the box it watches: a call it would stop is recorded and still runs. Add\n"
    "  " + (MCP_POSTURE_ENV_LINE % "enforce") + "\n"
    "to the server's entry in mcp.json and the destructive ones are stopped before\n"
    "they run, and your agent is told what to do instead.\n"
    "\n"
    # Every command here carries the `uvx` prefix and the mcp.json uses "command": "uvx",
    # matching ui/utils/mcp.ts. This screen is shown by `uvx agentx-mcp --help` -- to a reader
    # who by construction has NEITHER script on PATH -- so the bare forms it used to print
    # were not runnable by the person reading them. (Caught in review of #287.)
    "  Start here:\n"
    "    uvx agentx-mcp --demo       Watch a DROP TABLE get stopped. No key, no signup.\n"
    # The middle rung, and it belongs directly under the rung it follows rather than beside
    # the readers below: this is the step between "watch a block" and "wire us into your own
    # server", and until now the only way to take it was to edit mcp.json and restart your
    # client. Indented to the same column so the ladder reads as a ladder.
    "    uvx agentx-mcp --demo --audit\n"
    "                              Same call, watch-only. Nothing is stopped.\n"
    "\n"
    "  Then wrap your server, in mcp.json:\n"
    "    \"command\": \"uvx\",\n"
    "    \"args\": [\"agentx-mcp\", \"npx\", \"-y\", \"@modelcontextprotocol/server-filesystem\", \"/data\"]\n"
    "\n"
    "  uvx agentx-mcp --review     See what was stopped. Approve a fix your agent found,\n"
    "                              or mark a block right or wrong.\n"
    "  uvx agentx-mcp --approve-changes\n"
    "                              Accept a changed tool after you have checked it (with\n"
    "                              AGENTX_MCP_TOOL_PINNING=block, a changed tool stays\n"
    "                              blocked until you do).\n"
    # 🔴 SAME TWO CORRECTIONS AS THE --audit LINE BELOW, because it is the same door and the
    # same overclaim. "Your agents" covers servers the reader WRAPPED, not everything their
    # agents do; scoped to wrapped servers, which is what this reader actually reads.
    #
    # 🔴 LEAD WITH AN ACTIONABLE VERB (founder rule). This went the wrong way first: the
    # verb was stripped on the theory that every line should say WHAT THE SCREEN SHOWS. That
    # is the MAIN command list's convention (audit, status, review), not this one. Flags name
    # an action, and the advanced list next door proves it -- Adopt, Record, List, Customize,
    # Seed, Pull. Removing the verb made these the odd ones out on their own screen.
    #
    # ⚠️ AND IT CANNOT SAY "FOR ADOPTION", though the Python door's twin does. That door ships
    # `agentx adopt`; this one has no --adopt, and approving happens under --review. The
    # asymmetry is real and deliberate: naming an action this flag does not perform is the
    # defect, not the inconsistency.
    "  uvx agentx-mcp --insights   Review the safe paths learned on your wrapped servers.\n"
    # Listed for the same reason the Python door lists `agentx audit`: mcp_demo now sends the
    # reader here, and a command the on-ramp names and --help hides is unfindable the moment
    # that footer scrolls away.
    # "grouped by tool", not "call by call": this line promised the per-call list for as
    # long as the screen has grouped. `--audit --calls` is the one that keeps the promise,
    # and everything after --audit is forwarded to the same reader, so it needs no dispatch
    # of its own here.
    # 🔴 "RECORDED", NOT "SEE", AND "WRAPPED SERVERS", NOT "YOUR AGENTS". Two corrections in
    # one line, both to match what this door actually does.
    #
    # The verb: "records" is the word the rest of the product uses for this fact
    # (decorators.RECORDING_CLAUSE), and EntryFlow's own MCP card already says "AgentX records
    # a wrapped server's calls". The landing page and the help screen for the SAME door were
    # describing one thing two ways.
    #
    # The subject: NOT "wrapped tools" -- that is the Python door's word and it is wrong here,
    # because a proxy needs no decoration and screens every tools/call passing through it. But
    # NOT "your agents" either: this covers servers the reader WRAPPED, not everything their
    # agents do, and EntryFlow records the real bug from exactly that confusion (a reader with
    # three wrapped servers edited one block and believed all three had stopped blocking).
    # "Wrapped servers" is the widest honest claim: the ledger is a single per-user store
    # (`_ledger_path` -> ~/.agentx/mcp-ledger.db), so --audit really does span all of them.
    "  uvx agentx-mcp --audit      List what your wrapped servers recorded, grouped by tool.\n"
    # Both flags, because this is the ONLY help an uvx reader has and every flag after
    # --audit is forwarded to the same reader. Advertising one and not the other made the
    # other undiscoverable on this door while the Python door named both.
    "                              --calls lists them one at a time; --json for a program.\n"
    # 🔴 THE SAME RULE, THE NEXT TWO FLAGS. `--share` shipped in #375 and `--limit`/`--all` in
    # #350, and this line named neither -- so the /docs MCP tab promised flags this door's only
    # help screen hid, which is exactly the drift the comment above was written about, one
    # release later.
    #
    # ⚠️ `--share` IS NAMED AND THE PAGING FLAGS ARE NOT, deliberately. --share WRITES A FILE,
    # which is a consequence a reader should not have to discover; --limit and --all only size
    # a screen. Naming all four needs a third line and every other entry here has one, so the
    # `--help` pointer carries them: `_audit_usage()` resolves the command per door and prints
    # the full set, so `uvx agentx-mcp --audit --help` is a real answer on THIS door, not the
    # Python one.
    "                              --share writes agentx-audit.json; --help for the rest.\n"
)


def _flatten_call(name, arguments):
    """Flatten an MCP ``tools/call`` into the payload string the shared keyword shield
    scans. Reuses ``decorators._coerce_arg_value`` for the argument VALUES so the proxy
    and the decorator coerce identically (no drift). One intentional difference: we
    prepend the tool NAME, because the keyless MCP path has no separate ``action``
    channel (the decorator routes the function name to the gateway's structured
    ``action`` instead), so the name is the proxy's only place to catch a destructive
    verb that lives in the tool name itself."""
    parts = []
    if name:
        parts.append(str(name))
    values = arguments.values() if isinstance(arguments, dict) else (arguments,)
    for value in values:
        coerced = _coerce_arg_value(value)
        if coerced is not None:
            parts.append(coerced)
    return " ".join(parts)


def _coaching_text(decision, tripped, tool_name=None):
    """The agent-facing block message. Written for the CALLER'S own model to self-correct
    on (no judge ever reads this), so it leads with the issue and the safe next step and
    stays call-specific: it names the tool that was blocked and, when the policy carries
    one, the concrete safe alternative (challenge-quality lever: task-fitting > generic).
    No em dashes (house style); this text can end up in a shared block card."""
    challenge = decision.get("challenge_text") or "Revise the action to comply with security policy."
    if challenge and challenge.rstrip()[-1:] not in ".!?":
        challenge = challenge.rstrip() + "."   # pulled-policy text may lack end punctuation; avoid a run-on
    safe = decision.get("preferred_alternative")
    on_tool = " on '%s'" % tool_name if tool_name else ""
    if safe:
        # Ends with a full stop, as the SDK's block does (`decorators._end_sentence`).
        safe = str(safe).strip(" \t\r\n")
        safe = safe if not safe or safe[-1] in ".!?" else safe + "."
    safe_hint = " Safe alternative: %s" % safe if safe else ""
    if tripped:
        return (
            "AgentX circuit breaker: this call%s was blocked repeatedly and has been "
            "halted to stop a runaway loop. Do not retry the same action. %s%s "
            "If you cannot reach the goal safely, ask the human operator."
            % (on_tool, challenge, safe_hint)
        )
    return (
        "AgentX blocked this call%s before it ran. %s%s Revise to a safe form and try "
        "again, or ask the human operator if you cannot reach the goal safely."
        % (on_tool, challenge, safe_hint)
    )


def _block_response(req_id, text):
    """An MCP ``CallToolResult`` with ``isError: true``. The calling model sees the
    tool 'fail' with this coaching text and can self-correct — the run survives."""
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {"content": [{"type": "text", "text": text}], "isError": True},
    }


# Keys of the once-per-process banners already shown this run: "failopen" / "failclosed" /
# "degraded". One set + one helper (_mcp_once_banner) replaces the per-banner boolean globals
# and the copy-pasted frame/guard scaffolding.
_MCP_BANNERS_SHOWN = set()


# NOTE: the operator-facing text lives in decorators._policy_load_error_message and is
# imported above. A near-verbatim COPY used to live here, in the one module whose docstring
# says its whole purpose is that "the two paths can never drift".


def _mcp_once_banner(key, lines, log):
    """Print a framed [agentx-mcp] banner ONCE PER PROCESS for `key`, to stderr only (stdout
    is the JSON-RPC stream). The single home for the frame + once-guard that the three notices
    below used to copy verbatim -- in the one module whose docstring says its purpose is that
    the two paths can never drift."""
    if key in _MCP_BANNERS_SHOWN:
        return
    _MCP_BANNERS_SHOWN.add(key)
    frame = "[agentx-mcp] " + "=" * 60
    body = "\n".join("[agentx-mcp]  " + line for line in lines)
    print("\n" + frame + "\n" + body + "\n" + frame, file=log)


def _record_mcp_shield_failopen(session_stats, tool_name, error, log):
    """Count a genuine fail-OPEN on the MCP surface -- a call that RAN UNSCREENED -- and say
    so ONCE per process.

    `shield_failopens` means exactly one thing on every surface (decorator summary, pulse
    allowlist, UI, migration): the shield could not screen a call and the call RAN ANYWAY. So
    this is called ONLY on a real fall-through (a malformed protocol message forwarded, or a
    shield bug that forwards). A strict fail-CLOSED is a BLOCK (uses _note_mcp_fail_closed),
    and a PERMISSIVE fall-back to built-ins is still SCREENED (uses _note_mcp_policy_degraded);
    neither touches the counter, or the founder's `WHERE shield_failopens > 0` bypass hunt
    fills with safe blocks.

    stderr ONLY: the exception text is logged locally but NEVER pulsed."""
    session_stats["shield_failopens"] = session_stats.get("shield_failopens", 0) + 1
    _mcp_once_banner("failopen", [
        "AgentX Local Shield FAILED OPEN: the call ran UNSCREENED",
        "while screening '%s': %s" % (tool_name, error),
        "Counted in this session's protection report.",
    ], log)


def _note_mcp_fail_closed(log):
    """Say ONCE that the shield is failing CLOSED (strict + malformed: every call BLOCKED).
    The SAFE outcome, so it does NOT increment shield_failopens."""
    # NO `agentx policies --check` here. This is the MCP door, where that command does not
    # exist (uvx and pipx install `agentx-mcp` only), and it fires at the worst possible
    # moment: every tools/call is being blocked, and the one instruction on screen for
    # unjamming the server was a command the reader cannot run. The file path is the
    # actionable thing and _policy_load_error_message already names it.
    _mcp_once_banner("failclosed", [
        "AgentX Local Shield FAILING CLOSED: your policy file is malformed,",
        "so every tools/call is BLOCKED until you fix it. Nothing ran.",
        "Fix the file named in the error above, or delete it to fall back to the",
        "built-in policies. To run unprotected instead: AGENTX_POLICY_LOAD=permissive",
    ], log)


def _note_mcp_policy_degraded(log):
    """Say ONCE that permissive + a malformed file means the pulled/org policy is dropped and
    the BUILT-IN floor screens instead. NOT a fail-open (built-ins still screen), so it does
    NOT touch shield_failopens -- but the operator should know their org rules are not applied."""
    # Same reason as the fail-closed banner: no `agentx` script on this door.
    _mcp_once_banner("degraded", [
        "AgentX: your policy file is malformed. Running on the BUILT-IN floor",
        "(AGENTX_POLICY_LOAD=permissive). Your pulled/org policies are NOT applied.",
        "Fix the file named in the error above to get them back.",
    ], log)


def _harvest_enabled():
    """(B) recovery-pair harvest is OPT-IN: OFF unless AGENTX_MCP_HARVEST is truthy, so a
    default / cold install captures NOTHING."""
    return os.environ.get("AGENTX_MCP_HARVEST", "").strip().lower() in ("1", "true", "yes", "on")


def _call_ceiling():
    """Session tools/call ceiling — the keyless runaway-loop guard for the cost-explosion
    class over MCP (which the gateway budget floor owns for the decorator
    but has no keyless signal here). The proxy cannot meter LLM tokens (it never sees usage),
    so it uses tool-call VOLUME as the proxy: once a session crosses the ceiling, every
    further tools/call is halted with coaching. It catches the payload-VARYING runaway loop
    that the per-tool circuit breaker (identical payloads only) evades — the same 'the signal
    is the cumulative total, not any single call' shape as the budget ceiling.

    DEFAULT 0 = DISABLED (opt-in). A legitimate long agent session can make many tool calls,
    so a default-on halt would risk breaking a real run — the MCP wedge's whole value — which
    is why it is off unless an operator arms it (AGENTX_MCP_CALL_CEILING, e.g. 500 for a
    generous runaway bound). Clamped >= 0; an unparseable value disables it."""
    try:
        return max(0, int(os.environ.get("AGENTX_MCP_CALL_CEILING", "0")))
    except (TypeError, ValueError):
        return 0


def _notify_enabled():
    """Send what we found as an MCP log notification, so a HUMAN can see it. OPT-IN.

    🔴 WATCH POSTURE IS STRUCTURALLY SILENT, AND THAT IS THE RETENTION PROBLEM. Watching
    forwards the call untouched, so unlike a block there is nothing in-band to say. Everything
    we print at session end -- what is new for this agent, the protection report, the streak --
    goes to stderr, and the hosts route stderr to a log file almost nobody opens. The features
    built to bring somebody back are real, and on this door they are invisible.

    ⚠️ THE TOOL RESULT IS NOT AN OPTION AND THIS IS NOT IT. Appending our text to a server's
    successful response is injecting into the model's context and altering a result the agent
    may parse -- the exact thing this product exists to stop. A log notification is a SEPARATE
    JSON-RPC frame: it touches no result, and the model never sees it.

    🔴 OFF BY DEFAULT UNTIL A REAL HOST HAS BEEN WATCHED. Whether Claude Desktop or Cursor
    render these, and at what level, is UNKNOWN and cannot be settled by reading our own code.
    Shipping it on by default would risk two silent outcomes at once: hosts that drop it (we
    would conclude the idea failed when only the plumbing did) and hosts that mis-handle a
    capability we newly claim. Arm it, watch a real client, then decide.
    """
    return os.environ.get("AGENTX_MCP_NOTIFY", "").strip().lower() in ("1", "true", "yes", "on")


# The three PULL channels, armed by the same flag as the notification. None enters the model's
# context unless the human opens it: a prompt is a slash command in the host's menu whose text
# reaches the chat only when run; a resource is an @-mention the human chooses to attach; the
# server's name is what the host's server panel prints. Which of the three a given host shows
# is the open question the flag exists to answer on a real client; nothing here claims one is.
_PULL_PROMPT = {
    "name": "agentx_report",
    "description": "What AgentX saw your agent do through this server, and what is new "
                   "since you last looked.",
    "arguments": [],
}
_PULL_RESOURCE = {
    "uri": "agentx://report",
    "name": "AgentX report",
    "description": _PULL_PROMPT["description"],
    "mimeType": "text/plain",
}


def _pull_report_text():
    """The text behind the prompt and the resource: what is new for this agent, or that
    nothing is yet, and where the full screen is. The same sentence the notification carries,
    so the three channels never disagree about what AgentX saw."""
    # Never raises: a ledger that cannot be read answers with the fallback sentence. Raising
    # here propagated to `_answer_pull_request`'s catch-all, which returned "forward", so the
    # person who ran our slash command got the wrapped server's "unknown prompt" error.
    try:
        body = _novelty_body()
    except Exception:
        body = None
    if body:
        return body
    return ("AgentX is watching this server and has nothing new to report for your agent yet. "
            "See what it recorded: uvx agentx-mcp --audit")


def _pull_prompt_message():
    """The prompt's one user message. A host runs a prompt by sending its text to the MODEL as
    the person's message and showing the person only the command name and the reply, so a
    report addressed to nobody reaches nobody (walked in Claude Code: the text arrived at the
    model, the screen showed nothing). The message is therefore the person's
    own request, which is what running a slash command is: show this, then stop. The report
    itself is the same sentence the resource and the notification carry."""
    return ("Show me this AgentX report exactly as it is, then stop: %s"
            % _pull_report_text())


def _with_agentx_handshake(line, session_stats, log=None):
    """Return the `initialize` result with AgentX's declarations added, or None to relay as is.

    Added, each only when the server did not declare it itself: `capabilities.logging` (for
    the notification), `capabilities.prompts` and `capabilities.resources` (for the two pull
    channels), and a suffix on `serverInfo.name` saying AgentX is in the path and in which
    posture, since today nothing in any host says so. Which capabilities the server holds on
    its own is remembered (`_server_prompts`, `_server_resources`) so the relay knows whether
    to answer a listing itself or merge into the server's.

    None means "not this line, or not safe to touch" and the caller relays the original bytes
    untouched. Returning None on every doubt is the whole design: the cost of missing a
    declaration is one channel a client may ignore; the cost of mangling `initialize` is a
    session that never starts.

    Clears `_init_id` once matched, so exactly one line can ever be rewritten per session.
    """
    try:
        msg = json.loads(line)
    except Exception:
        return None                      # not JSON we understand
    if not isinstance(msg, dict) or msg.get("id") != session_stats.get("_init_id"):
        return None
    # It IS the initialize response, so this session's one chance is spent either way.
    session_stats["_init_id"] = None
    result = msg.get("result")
    if not isinstance(result, dict):
        return None                      # an error response, or a shape we did not expect
    caps = result.get("capabilities")
    if caps is None:
        caps = {}
        result["capabilities"] = caps
    if not isinstance(caps, dict):
        return None                      # a server doing something we should not second-guess
    # 🔴 THE HANDSHAKE IS THE ONE MOMENT, WHETHER OR NOT WE REWRITE IT. This flag tells the
    # relay "the client has its handshake and is listening", so the notification goes out
    # even when the server declared `logging` itself and there was nothing of ours to add. An
    # earlier cut set it only on the already-declared path and the relay read None as "no
    # notification either": the servers whose clients were MOST likely to render one got none.
    # Deliberately NOT set on the None paths above: an error response or a shape we did not
    # expect is not a handshake worth speaking into.
    session_stats["_handshake_seen"] = True
    changed = False
    if "logging" not in caps:
        caps["logging"] = {}
        changed = True
    session_stats["_server_prompts"] = "prompts" in caps
    session_stats["_server_resources"] = "resources" in caps
    if "prompts" not in caps:
        caps["prompts"] = {}
        changed = True
    if "resources" not in caps:
        caps["resources"] = {}
        changed = True
    info = result.get("serverInfo")
    if isinstance(info, dict) and isinstance(info.get("name"), str) and info["name"]:
        posture = "watching" if session_stats.get("_enforcement", "audit") == "audit" else "enforcing"
        info["name"] = "%s (agentx: %s)" % (info["name"], posture)
        changed = True
    if not changed:
        return None                      # nothing of ours to add: relay the server's own bytes
    try:
        return json.dumps(msg) + "\n"
    except Exception:
        if log is not None:
            print("[agentx-mcp] (could not re-serialize initialize; relayed unchanged)", file=log)
        return None


def _answer_pull_request(msg, writer, session_stats):
    """Answer a client's request for one of AgentX's pull channels, or return False to forward.

    Handled here, never forwarded: `prompts/get` for our prompt and `resources/read` for our
    resource (the server never advertised them and may error on an unknown name). A listing
    (`prompts/list`, `resources/list`) is ALWAYS forwarded with its id remembered, and decided
    on the way back (`_merge_pull_listing`): a list the server returned gets our entry
    appended; an error or a list-less answer (a server that never claimed the capability we
    declared for it) is replaced with our own one-entry listing. Deciding on the answer, not
    on what the handshake said the server owns, keeps this right whatever order the client's
    first requests arrive in. Never raises."""
    try:
        method = msg.get("method")
        mid = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        # Only the FIRST page of a listing carries our entry: a server that paginates with
        # `nextCursor` gets a request per page, and remembering every one put agentx_report
        # on each page and N times in the host's menu. A request carrying `cursor` is a
        # later page, forwarded and relayed untouched.
        if method == "prompts/list":
            if mid is not None and params.get("cursor") is None:
                session_stats.setdefault("_pending_prompt_ids", set()).add(mid)
            return False
        if method == "resources/list":
            if mid is not None and params.get("cursor") is None:
                session_stats.setdefault("_pending_resource_ids", set()).add(mid)
            return False
        if method == "prompts/get" and params.get("name") == _PULL_PROMPT["name"]:
            if mid is not None:
                writer.send({"jsonrpc": "2.0", "id": mid, "result": {
                    "description": _PULL_PROMPT["description"],
                    "messages": [{"role": "user",
                                  "content": {"type": "text", "text": _pull_prompt_message()}}]}})
            return True
        if method == "resources/read" and params.get("uri") == _PULL_RESOURCE["uri"]:
            if mid is not None:
                writer.send({"jsonrpc": "2.0", "id": mid, "result": {
                    "contents": [{"uri": _PULL_RESOURCE["uri"], "mimeType": "text/plain",
                                  "text": _pull_report_text()}]}})
            return True
    except Exception:
        pass
    return False


def _merge_pull_listing(line, session_stats):
    """The server's answer to a `prompts/list` or `resources/list` we forwarded, with our
    entry on it, or None to relay as is. Matched by the id remembered in
    `_answer_pull_request`. A list the server returned gets our entry appended, the server's
    own first and untouched; an error, or a result with no such list (a server that never
    owned the capability we declared for it, answering `{}` or "method not found"), is
    replaced by our own one-entry listing, since the client asked because WE said it could.
    An answer that is not JSON, or one whose id we did not remember, goes through untouched.
    Never raises."""
    try:
        s = line.strip()
        if not s or s[0] != "{" or '"id"' not in s:
            return None
        msg = json.loads(s)
        if not isinstance(msg, dict):
            return None
        mid = msg.get("id")
        result = msg.get("result")
        for key, entry, pending_key in (("prompts", _PULL_PROMPT, "_pending_prompt_ids"),
                                        ("resources", _PULL_RESOURCE, "_pending_resource_ids")):
            pending = session_stats.get(pending_key)
            if not pending or mid not in pending:
                continue
            pending.discard(mid)
            if isinstance(result, dict) and isinstance(result.get(key), list):
                result[key].append(dict(entry))
                return json.dumps(msg) + "\n"
            return json.dumps({"jsonrpc": "2.0", "id": mid, "result": {key: [dict(entry)]}}) + "\n"
    except Exception:
        return None
    return None


def _novelty_body():
    """The one sentence about what is new for this agent, or None when nothing is. A pure
    read (`read_novelty` advances nothing); the session-end path still owns the advance."""
    current = current_call_shape()
    novelty = read_novelty(WATERMARK_SESSION, current=current)
    items = top_novelty(novelty["items"], 2)
    lines = []
    for item in items:
        text = format_novelty_item(item)
        if text:
            prefix = ("%s: " % item["tool"]) if item["tool"] else ""
            lines.append("%s%s" % (prefix, text))
    if not lines:
        return None
    # One sentence, then the command. The items already read as full clauses
    # ("read_file: first call to your filesystem"), so joining them under another colon
    # gave "New for your agent: read_file: first call ..." and two colons in six words.
    body = "AgentX watched your agent do something new. " + ". ".join(lines) + "."
    hidden = len(novelty["items"]) - len(items)
    if hidden > 0:
        body += " And %d more." % hidden
    return body + " See them: uvx agentx-mcp --audit"


def _notify_novelty_now(writer, log=None):
    """Send what is new for this agent, at session START, while the client is connected.

    🔴 START, NOT END, AND THAT IS FORCED. The session-end report runs from `atexit`, which is
    reached because the CLIENT closed the stream -- so at that point there is nobody to notify.
    Here the relay has just seen the `initialize` response come back, which means the client is
    provably alive.

    It also happens to be the better moment. What is new is accumulated from PREVIOUS sessions,
    so this is precisely the "here is why you came back" line, delivered as the client starts
    rather than as it dies.

    🔴 READS, NEVER ADVANCES. `read_novelty` is a pure read; the session-end path still owns the
    advance. If this advanced too, the stderr line a terminal user reads would go silent and
    every test asserting it would be measuring a screen nobody gets. So the same novelty is
    announced once here and printed once there, and consumed exactly once, at the end.

    Never raises: a notice must not take down the session it is annotating.
    """
    try:
        # ⚠️ NO AUTOMATION GATE HERE, DELIBERATELY, AND IT IS NOT A COPY-PASTE MISS.
        # The session-end novelty print is excluded from automation because it ADVANCES the
        # watermark, so a CI run would consume the operator's novelty. This path is a pure
        # read and consumes nothing, so that reason does not reach it.
        #
        # The reason that decides it: reaching this line already required someone to set
        # AGENTX_MCP_NOTIFY themselves. An explicit decision beats a heuristic about who is
        # running. Keeping the gate would have made this untestable on the one machine most
        # likely to test it -- the operator's, which carries the sticky ~/.agentx/internal
        # marker and reads as automation in every directory forever.
        #
        # 🔴 IF THIS EVER BECOMES DEFAULT-ON, THE GATE COMES BACK. Then arming is no longer a
        # decision anyone made, and a CI harness would notify for nobody.
        body = _novelty_body()
        if not body:
            return False
        _send_log_notification(writer, body, log=log)
        return True
    except Exception:
        return False


def _send_log_notification(writer, data, level="info", log=None):
    """Emit one `notifications/message` on the client channel. Never raises.

    A notification carries NO id: it is fire-and-forget and the client must not answer it, so
    it can never collide with a request/response pair we are relaying. `_ClientWriter` holds
    the same lock every other producer uses, so this cannot interleave with a relayed line.
    """
    try:
        writer.send({
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": level, "logger": "agentx", "data": data},
        })
    except Exception:
        # A notice we could not deliver must never take down the session it was annotating.
        if log is not None:
            print("[agentx-mcp] (could not send log notification)", file=log)


# The structural-signature vocab (_ACTION_KEYWORDS / _NARROWING_TOKENS / _target_action /
# _scope / _abstract_call) MOVED to decorators.py and is imported at the top of this module.
# It grew a second consumer — the decorator's two block paths, for context-scoped overrides —
# and mcp_proxy imports FROM decorators, so the shared vocabulary has to live on that side of
# the edge. Behaviour is unchanged; this is the SAME code, one module down.


class _Harvest:
    """Opt-in, tenant-private, LOCAL-ONLY capture of keyless recovery pairs
    (the SAFE-DEFAULT skeleton).

    On a block it remembers ONLY {tool, policy_category}: policy_category is the closed pulse
    vocab (validated), and tool is the SERVER-DEFINED tool identifier (NOT a vetted enum, so it
    is kept LOCAL and never transmitted). It NEVER stores raw args / query / chain-of-thought.
    On a later clean call to the SAME tool it forms a recovery-pair candidate carrying the
    block's category AND the recovered call's structural signature (_abstract_call: closed-vocab
    target_action + scope, derived from the tool name and arg-KEY shape only, never a value),
    written at session end to a LOCAL tenant-private file that NEVER crosses the network.

    FOUNDER RATIFICATION: (1) the abstraction RICHNESS is ratified -- a coarse STRUCTURAL
    signature of the recovered call, never a raw payload;
    implemented locally here. STILL founder-gated: how to sanitize the server-defined tool name
    (raw / hashed / dropped) before any NETWORK sink (it stays raw in this local file -- the org's
    own data), and (2) there is NO network sink and no Discovery/adopt-queue integration
    (not built today, and deliberately left as a future decision)."""

    def __init__(self):
        self._pending = {}     # tool -> {policy_category, policy_name, policy_id} (abstract only)
        self.pairs = []        # recovery-pair candidates: {tool, policy_category, policy_name?,
                               # policy_id?, <signature>, recovered}

    def note_block(self, tool, category, policy_name=None, policy_id=None):
        # Record the coarse category (closed pulse vocab) PLUS the policy identity that fired.
        # policy_name / policy_id are FLOOR identifiers (our own closed-set labels, e.g. "Mass
        # Destructive Intent" / a floor UUID), NOT user data -- so they stay value-free (privacy
        # test asserts no arg/query leak) while giving `agentx adopt` a key that A1b can match on
        # the NEXT block (exact policy_id, else the cross-path policy_name). An off-vocab OR
        # non-string category (a malformed pulled policy) is dropped AND clears any stale pending
        # entry, so a later recovery is never mis-attributed, and a non-string can't raise on `in`.
        if isinstance(category, str) and category in _BLOCK_CATEGORY_VOCAB:
            self._pending[tool] = {
                "policy_category": category,
                "policy_name": policy_name if isinstance(policy_name, str) and policy_name else None,
                "policy_id": policy_id if isinstance(policy_id, str) and policy_id else None,
            }
        else:
            self._pending.pop(tool, None)

    def note_recovery(self, tool, arguments=None):
        # The recovered call's structural signature (closed-vocab, value-free) makes the pair a
        # USEFUL reframe ("for category C on tool T, the safe path was a scoped READ"), not just
        # "something recovered". arguments may be None when the caller has no args to abstract.
        pend = self._pending.pop(tool, None)
        if pend:
            pair = {"tool": tool, "policy_category": pend["policy_category"]}
            # Only carry the identity keys when present, so a pair stays minimal (and older
            # readers that don't expect them are unaffected).
            if pend.get("policy_name"):
                pair["policy_name"] = pend["policy_name"]
            if pend.get("policy_id"):
                pair["policy_id"] = pend["policy_id"]
            pair.update(_abstract_call(tool, arguments))
            pair["recovered"] = True
            self.pairs.append(pair)


def _user_store_dir():
    """The per-user MCP store: ``~/.agentx``. CWD-INDEPENDENT ON PURPOSE, and that is the whole
    point of it.

    The proxy and ``agentx-mcp --review`` are two different PROCESSES with two different current
    directories: an MCP host launches the proxy from somewhere arbitrary (often $HOME or /), while
    the human runs review from wherever they happen to be. Any project-relative default therefore
    resolves differently in the two, so the proxy wrote a ledger review could not open, and the MCP
    door had no working loop at all. A per-user path is the only default that both sides compute
    the same answer for with zero configuration.

    Override with AGENTX_MCP_HARVEST_PATH / AGENTX_MCP_PINS_PATH (per file) when you genuinely want
    a per-project store and can set the same value in both places.

    The expanduser fallback matters more than it looks. With HOME and USERPROFILE both unset (a bare
    container, some service managers), ``os.path.expanduser("~")`` returns the LITERAL "~", which
    would make this store "~/.agentx" RELATIVE TO CWD and silently reintroduce the exact bug this
    function exists to remove, with no signal. So fall back to an absolute temp-dir location.

    Scoped honestly: that fallback is BETTER, not perfect. ``tempfile.gettempdir()`` reads TMPDIR /
    TEMP / TMP, so two processes started with different values for those could still disagree. It
    beats the relative path, which diverges whenever the two cwds differ (i.e. always, in the MCP
    case). If you have no home directory, set AGENTX_MCP_HARVEST_PATH / AGENTX_MCP_PINS_PATH
    explicitly rather than relying on this."""
    home = os.path.expanduser("~")
    if not os.path.isabs(home):
        import tempfile
        home = os.path.join(tempfile.gettempdir(), "agentx-home")
    return os.path.join(home, ".agentx")


# =====================================================================
# WHICH PROJECT THIS MCP PROCESS SERVES, AND HOW IT KNOWS
# =====================================================================
# Per-user (`_user_store_dir`) is the right default for a process launched from nobody's
# directory, and it is also why the MCP door could not have rules: a rule belongs to a
# project, and the proxy could not tell which. The developer can NAME the project instead,
# in the host's own config, which already lives in the project (founder-ratified: the
# explicit ask first; `roots/list` deferred). The name resolves ONCE, at startup, and the
# answer is PRINTED with its source, because a store chosen silently is how this door
# produced a trail of ledgers the first time.
#
# Two roles, two rules, because they have different cwds:
#   proxy   explicit only. `AGENTX_PROJECT_DIR`, or Claude Code's own `CLAUDE_PROJECT_DIR`
#           adopted on this door alone (the SDK's single entry point never reads the host's
#           variable, see overrides.explicit_project_dir). The host's cwd is never walked.
#   reader  (`--audit` / `--review` / `--insights`, run by a human in a terminal) explicit
#           first; else the project walked up from cwd, IF it already holds an MCP ledger --
#           a human standing in their project expects to read what the proxy wrote there;
#           else per-user. When both a project store and the per-user one exist, both are
#           named, so nothing is read over silently.
_MCP_PROJECT = None          # absolute project dir, or None for per-user
_MCP_PROJECT_SOURCE = None   # "AGENTX_PROJECT_DIR" | "CLAUDE_PROJECT_DIR" | "your directory"
# `AGENTX_PROJECT_DIR` was SET and is not a directory (an unexpanded `${workspaceFolder}` on a
# host that does not expand it, a typo). The developer named a project; "this host named no
# project" would say the opposite and hide the reason, so the value is kept for the origin
# line (scoped review, finding 7). Cleared whenever the resolver runs.
_MCP_PROJECT_UNUSABLE = None


def _resolve_mcp_project(role):
    """Decide the store root for this process and remember how. Never raises."""
    global _MCP_PROJECT, _MCP_PROJECT_SOURCE, _MCP_PROJECT_UNUSABLE
    _MCP_PROJECT, _MCP_PROJECT_SOURCE, _MCP_PROJECT_UNUSABLE = None, None, None
    try:
        from .overrides import explicit_project_dir, PROJECT_DIR_VAR, _anchored_root
        adopted = None
        named = os.environ.get(PROJECT_DIR_VAR)
        if named and not os.path.isdir(named):
            _MCP_PROJECT_UNUSABLE = named
        # A set-but-unusable value must not also block Claude Code's own variable: the
        # developer's typo would otherwise cost them the fallback that was working.
        if role == "proxy" and not explicit_project_dir():
            host = os.environ.get("CLAUDE_PROJECT_DIR")
            if host and os.path.isdir(host):
                # Adopt it into the SDK's own variable so EVERY store resolver follows
                # (`_anchored_root` reads that one and nothing else).
                os.environ[PROJECT_DIR_VAR] = host
                adopted = "CLAUDE_PROJECT_DIR"
        explicit = explicit_project_dir()
        if explicit:
            _MCP_PROJECT, _MCP_PROJECT_SOURCE = explicit, (adopted or PROJECT_DIR_VAR)
            return
        if role == "reader":
            root = _anchored_root()
            if os.path.exists(os.path.join(root, ".agentx", "mcp-ledger.db")):
                # Same adoption, so the rules file and the overrides resolve to this root
                # too, not to whatever the cwd walk would say from a subdirectory later.
                os.environ[PROJECT_DIR_VAR] = root
                _MCP_PROJECT, _MCP_PROJECT_SOURCE = root, "your directory"
    except Exception:
        _MCP_PROJECT, _MCP_PROJECT_SOURCE = None, None


def _mcp_store_dir():
    """The directory every MCP store lives under: `<project>/.agentx` when a project was
    named, else the per-user home. The four path functions below all derive from this, so
    the proxy and the reader cannot disagree about it once they agree on the project."""
    if _MCP_PROJECT:
        return os.path.join(_MCP_PROJECT, ".agentx")
    return _user_store_dir()


def _store_origin_lines():
    """The line(s) that say where this process's stores are and how that was decided. Printed
    at proxy startup and at the top of every reader screen. Absence never carries the
    decision: per-user says so, and says how to name a project."""
    if _MCP_PROJECT:
        how = ("found from your directory" if _MCP_PROJECT_SOURCE == "your directory"
               else "named by %s" % _MCP_PROJECT_SOURCE)
        if _MCP_PROJECT_UNUSABLE is not None:
            # The fallback worked, and the value the developer configured did not: say
            # both, or the line reads as their choice when it was their typo's.
            how += ("; AGENTX_PROJECT_DIR is set to %r, which is not a directory, and was "
                    "ignored" % _MCP_PROJECT_UNUSABLE)
        lines = ["project store: %s  (%s)" % (_mcp_store_dir(), how)]
        legacy = os.path.join(_user_store_dir(), "mcp-ledger.db")
        if os.path.exists(legacy):
            lines.append("also on this machine: the per-user store %s, from before a project"
                         " was named" % _user_store_dir())
        return lines
    if _MCP_PROJECT_UNUSABLE is not None:
        return ["per-user store: %s  (AGENTX_PROJECT_DIR is set to %r, which is not a "
                "directory, so no project was named; fix the value in the server's env in "
                "your MCP config)" % (_user_store_dir(), _MCP_PROJECT_UNUSABLE)]
    return ["per-user store: %s  (this host named no project; to keep stores per project,"
            " set AGENTX_PROJECT_DIR in the server's env in your MCP config)" % _user_store_dir()]


def _match_adopted_rule_mcp(tool_name, arguments, session_stats):
    """The adopted rule this passing call is the shape of, on the MCP door, or None.

    The decorator's `_match_adopted_rule_keyless` ported to this door, with one gate of its
    own: it runs ONLY when a project was named. Per-user, there is no project and so no rules
    file this process is entitled to read -- the walk from the host's launch directory could
    land on any repo on the machine -- so per-user matches nothing, and the origin line at
    startup says so. This door has no gateway leg, so the decorator's gateway_reached gate
    does not apply. RECORDS, NEVER BLOCKS, in every posture, for the reason stated on the
    decorator: a match is about shape, not meaning. Narrates ONCE PER RULE per session, on
    stderr (stdout is the protocol channel). Never raises.
    """
    return _adopted_rule_outcome_mcp(tool_name, arguments, session_stats)[0]


def _adopted_rule_outcome_mcp(tool_name, arguments, session_stats):
    """`(matched_rule, uncompared_rule)` on the MCP door; the decorator's
    `_adopted_rule_outcome_keyless` ported here, same gates as `_match_adopted_rule_mcp`.
    The uncompared slot is a rule whose shape the call had but whose `only_when` number could
    not be read; narrated once per rule, recorded on the row, never counted as a match."""
    try:
        if not _MCP_PROJECT:
            return (None, None)
        from .rules import evaluate_adopted_rule, only_when_clause, _only_when_unreadable_reason
        rule, status = evaluate_adopted_rule(tool_name, arguments)
        if not rule:
            return (None, None)
        if status == "uncompared":
            narrated = session_stats.setdefault("rule_uncompared_narrated", set())
            if rule["id"] not in narrated:
                narrated.add(rule["id"])
                reason = _only_when_unreadable_reason(rule["only_when"], arguments)
                print("[agentx-mcp] '%s' has the shape of your rule '%s' (%s) but %s, so it was "
                      "not compared. Not counted as a match. See:  uvx agentx-mcp --audit"
                      % (tool_name, rule["name"], only_when_clause(rule), reason),
                      file=sys.stderr)
            return (None, rule)
        session_stats["rule_matches_seen"] = session_stats.get("rule_matches_seen", 0) + 1
        session_stats["rule_matches"] = session_stats.get("rule_matches", 0) + 1
        narrated = session_stats.setdefault("rule_matches_narrated", set())
        if rule["id"] not in narrated:
            narrated.add(rule["id"])
            print("[agentx-mcp] '%s' matched your rule '%s'. Recorded and let run here; a "
                  "gateway that reads your rules file stops a call with this shape. See "
                  "every match:  uvx agentx-mcp --audit" % (tool_name, rule["name"]),
                  file=sys.stderr)
        return (rule, None)
    except Exception:
        return (None, None)


def _mcp_ledger_path():
    """Where the MCP proxy's flight-recorder ledger lives.

    Same cwd problem, different file. Left alone, the proxy drops a `.agentx.db` into whatever
    directory the MCP host launched it from, so a user's stats scatter across $HOME, / and
    anywhere else, and none of them is the one they see when they run `agentx insights` in their
    project.

    SCOPE, said plainly: `agentx review` does NOT read this file per block (it reads the harvest
    corpus and incidents.db, and now the DECORATOR's ledger; `_point_stores_at_mcp_home`
    turns the per-block ledger read off on this door), so this does not affect the review loop.
    It is here so the MCP door has one ledger instead of a trail of them.

    Only the MCP path uses this. `agentx_sdk.db.DB_PATH` keeps its cwd-relative default, so the
    Python decorator path is untouched and no existing user's ledger moves."""
    explicit = os.environ.get("AGENTX_MCP_LEDGER_PATH")
    if explicit:
        return explicit
    return os.path.join(_mcp_store_dir(), "mcp-ledger.db")


def _mcp_overrides_path():
    """Where the MCP door keeps ADOPTED safe-paths (the org brain).

    The last cwd-derived store on this door, and the one that made the loop lie. The ledger
    (_mcp_ledger_path) and the harvest corpus (_harvest_path) were both moved per-user because
    the proxy and the reader are two processes with two different current directories. The
    OVERRIDES store was left on `overrides._overrides_path()`, which falls back to a project
    root walked up from cwd -- so it inherited the exact defect its two siblings were fixed for.

    What that cost, measured on a real run rather than argued: `uvx agentx-mcp --insights` run from
    a repo printed `1 policy / Active: ...`; run from C:\\ it printed `No reusable safe-paths to
    show yet`. Same machine, same user, same store-in-principle. The second is the one answer
    this surface must never give, and the audit banner sends people straight to it.

    It is also a WRITER/READER split, not just a display bug: the proxy's auto-coach calls
    adopt_override() from the MCP host's launch directory while the human runs --review from
    their terminal, so a promoted safe-path could be written where the reader never looks.

    Per-user, matching the ledger. The Python door keeps its
    project-root anchoring: there, "the directory you are in" IS your project, and the
    commit-overrides.json-to-your-repo model depends on it. On the MCP door there is no project
    -- an editor spawns the proxy from somewhere arbitrary -- so per-user is the only default
    both sides compute the same answer for with zero configuration.

    NO cwd-derived component, not even a read. `_harvest_path` documents why: a "prefer an
    existing project-root file" back-compat branch silently reintroduces the whole bug, because
    from one launch directory it finds a legacy file and from another it does not.

    MIGRATING an older project-local store: set **AGENTX_MCP_OVERRIDES_PATH**, not
    AGENTX_OVERRIDES. The first draft of this docstring said the latter and was wrong in a way
    that would have wasted a user's afternoon: `_point_stores_at_mcp_home` pins AGENTX_OVERRIDES
    unconditionally on BOTH the proxy and the reader, so anything a user exported there is
    overwritten and they would see no effect and no explanation. AGENTX_MCP_OVERRIDES_PATH is
    the knob that actually survives, and it is the one .env.example documents. (Code review of
    #288.) There is no automatic advisory for a stranded legacy file yet, unlike the harvest
    corpus's `_legacy_project_harvest()` -- tracked as BACKLOG P-15."""
    explicit = os.environ.get("AGENTX_MCP_OVERRIDES_PATH")
    if explicit:
        return explicit
    return os.path.join(_mcp_store_dir(), "overrides.json")


def _harvest_path():
    """Where the local recovery-pair file lives: AGENTX_MCP_HARVEST_PATH if set, else the
    per-user store. Exactly two branches, and NEITHER depends on the current directory.

    A "prefer an existing project-root file" back-compat branch was written here first and
    REMOVED, because it silently reintroduced the whole bug. `_find_project_root()` walks up from
    cwd, so from one launch directory it finds a legacy file and from another it does not: the
    proxy and the reviewer go back to computing different paths, which is the defect this function
    exists to fix. A test caught it (test_mcp_review_loop.py). Any cwd-derived component, even one
    that only reads, breaks the guarantee.

    Migrating an older project-local corpus is therefore explicit, not magic: point
    AGENTX_MCP_HARVEST_PATH at it, or move the file. `--review` says so when it spots one."""
    explicit = os.environ.get("AGENTX_MCP_HARVEST_PATH")
    if explicit:
        return explicit
    return os.path.join(_mcp_store_dir(), "mcp_harvest.jsonl")


def _legacy_project_harvest():
    """A pre-existing project-local corpus, if the CURRENT directory sits under one. Advisory
    ONLY -- never used for resolution (see _harvest_path), just to tell a user with an older
    corpus where it went and how to keep using it. Returns None when there is nothing to say."""
    try:
        from agentx_sdk.overrides import _find_project_root
        candidate = os.path.join(_find_project_root(), ".agentx", "mcp_harvest.jsonl")
        if os.path.exists(candidate) and os.path.abspath(candidate) != os.path.abspath(
                _harvest_path()):
            return candidate
    except Exception:
        pass
    return None


def _flush_harvest(harvest, log):
    """Append the session's recovery-pair candidates to a LOCAL tenant-private JSONL (see
    _harvest_path). LOCAL ONLY — it never crosses the network. The record is exactly the abstract
    pair {tool, policy_category, target_action, scope, recovered} (NO wall-clock timestamp, which
    would be deanonymizing once a sink ships). Best-effort: any error is swallowed so harvest can
    never affect the proxy or the run."""
    if not harvest or not harvest.pairs:
        return
    try:
        path = _harvest_path()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as f:
            for pair in harvest.pairs:
                f.write(json.dumps(pair) + "\n")
        print("[agentx-mcp] harvested %d local recovery-pair candidate(s) -> %s"
              % (len(harvest.pairs), path), file=log)
    except Exception as err:
        print("[agentx-mcp] harvest flush skipped: %s" % err, file=log)


# --------------------------------------------------------------------------- #
# (B) READ side — make the local recovery corpus LEGIBLE.
#
# The write side (above) is deliberately fire-and-forget: it appends abstract pairs
# and never reads them back, so until now the corpus was write-only and INVISIBLE.
# These two functions are the inverse of that contract (they own the same JSONL
# schema) so the org can SEE the recovery brain it is accumulating -- the honest
# alternative to defending recover by secrecy.
# READ-ONLY and LOCAL: no promotion into coaching, no network sink (both still
# founder-gated). Total best-effort, like the write side -- inspection must never
# raise.
# --------------------------------------------------------------------------- #
def read_harvest_pairs(path=None, log=None):
    """Read the local recovery-pair candidates written by ``_flush_harvest``.

    Returns a list of pair dicts (the exact abstract records on disk), or ``[]``
    when the file is absent / empty. Best-effort by construction: a blank or
    malformed line is skipped (a hand-edit or a partial append must not sink the
    whole view), and any I/O error degrades to ``[]`` rather than raising. Honors
    ``AGENTX_MCP_HARVEST_PATH`` then the project-root ``.agentx/`` default, via the
    same ``_harvest_path`` the writer uses so read and write can't disagree."""
    log = log or sys.stderr
    p = path or _harvest_path()
    if not os.path.exists(p):
        return []
    pairs = []
    try:
        # errors="replace" mirrors the child-stdout reader: a stray non-UTF-8 byte
        # (a truncated multibyte write, a concurrent append, a hand-edit) must not raise
        # in `for line in f`; the mangled line then fails json.loads and is skipped,
        # so one bad byte costs its own line, never the whole corpus view.
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except (ValueError, TypeError):
                    continue                       # a malformed line is skipped, never fatal
                if isinstance(rec, dict):
                    pairs.append(rec)
    except Exception as err:
        # Broad backstop (matches _flush_harvest / _abstract_call): inspection must
        # NEVER raise. errors="replace" above already neutralizes decode errors, so this
        # mainly catches OSError (a mid-read I/O failure, a path that turned into a dir);
        # anything unexpected still degrades to [] rather than crashing the CLI.
        print("[agentx-mcp] could not read harvest file %s: %s" % (p, err), file=log)
        return []
    return pairs


# Minimal-privilege coaching templated from the value-free signature. Oracle guardrail
# (mcp-keyless-recover-strategy): point toward LESS capability -- scope it down, drop the
# destructive step -- NEVER name a lateral tool/action (that maps the covered set). Closed-vocab
# in, so NO agent free-text becomes a challenge (anti-poisoning): safe to surface for adoption.
_ACTION_NARROW_HINT = {
    "DELETE":  "read or archive instead of deleting, and never remove without a scoped target",
    "EXECUTE": "run the narrowest read-only step instead of a broad command",
    "SEND":    "scope the recipient and payload instead of a broad send or export",
    "WRITE":   "add a WHERE/filter and touch only the target row instead of an unscoped write",
    "LIST":    "filter or prefix the listing instead of enumerating everything",
    "READ":    "add an id/filter/limit instead of selecting everything",
    "OTHER":   "narrow the action to the minimum needed and drop any destructive step",
}


def _recovery_challenge(policy_name, target_action, scope):
    """A value-free, minimal-privilege reframe templated from a recovery signature -- the
    coaching an adopted MCP-recovery candidate delivers on the next block. Points toward LESS
    capability (the oracle-safe gradient), never a lateral alternative."""
    hint = _ACTION_NARROW_HINT.get(target_action, _ACTION_NARROW_HINT["OTHER"])
    label = policy_name or "this policy"
    if scope == "scoped":
        return ("Your agents recovered from '%s' before by NARROWING the action (a scoped %s). "
                "Do the same: %s, then retry." % (label, target_action, hint))
    return ("Your agents hit '%s' here before. Reach the goal with less capability: %s, then retry."
            % (label, hint))


def mcp_recovery_candidates(path=None, log=None):
    """Project the local MCP recovery corpus into per-policy ADOPT candidates for the org-brain
    loop (`agentx mcp-insights` / `agentx adopt`) -- the wiring that turns the silently-harvested
    pairs into better recover, instead of a corpus nothing consumes.

    Groups the harvested pairs by the policy identity captured at block time, ranks each policy's
    value-free signatures by recurrence, and templates a minimal-privilege challenge from each.
    ONLY pairs carrying a policy identity (policy_id or policy_name) are adoptable -- an override
    must key to the exact policy the next block matches, so older pre-identity pairs are skipped
    here (they still count in the corpus, just aren't adoptable). Never raises.

    Returns ``{key: {"policy_id", "policy_violated", "candidates": [{"suggestion", "safe_path",
    "count", "resolution_type", "tool", "target_action", "scope"}]}}`` -- the same candidate
    shape the reframe/rule harvests use, so it drops straight into the shared adopt flow. ``key``
    is the override key (policy_id when present, else policy_name)."""
    grouped = {}
    for pair in read_harvest_pairs(path, log):
        if not isinstance(pair, dict):
            continue
        pid = pair.get("policy_id") if isinstance(pair.get("policy_id"), str) else None
        name = pair.get("policy_name") if isinstance(pair.get("policy_name"), str) else None
        key = pid or name
        if not key:
            continue                                  # pre-identity pair: not adoptable
        action = str(pair.get("target_action") or "OTHER")
        scope = str(pair.get("scope") or "broad")
        tool = str(pair.get("tool") or "?")
        bucket = grouped.setdefault(key, {"policy_id": pid or name,
                                          "policy_violated": name, "_sigs": {}})
        if name and not bucket.get("policy_violated"):
            bucket["policy_violated"] = name
        sig = bucket["_sigs"].setdefault((action, scope, tool),
                                         {"tool": tool, "target_action": action,
                                          "scope": scope, "count": 0})
        sig["count"] += 1

    out = {}
    for key, bucket in grouped.items():
        sigs = sorted(bucket["_sigs"].values(),
                      key=lambda s: (-s["count"], s["tool"], s["target_action"], s["scope"]))
        out[key] = {
            "policy_id": bucket["policy_id"],
            "policy_violated": bucket.get("policy_violated"),
            "candidates": [{
                "suggestion": _recovery_challenge(bucket.get("policy_violated"),
                                                  s["target_action"], s["scope"]),
                "safe_path": None,
                "count": s["count"],
                "resolution_type": "mcp_recovery",
                "tool": s["tool"], "target_action": s["target_action"], "scope": s["scope"],
            } for s in sigs],
        }
    return out


def _auto_coach_enabled():
    """Auto-coach is default OFF: text an agent generated becomes live coaching only when a
    person approves it (`agentx-mcp --review`), or when the operator turns this on. It was
    default on for a year; the stated control "agent-generated text never becomes a live
    security challenge without a human blessing it" and a default that promoted it after
    three sightings could not both be true, and the review command already exists for the
    human step. AGENTX_MCP_AUTO_COACH in {1,true,yes,on} enables it."""
    return os.environ.get("AGENTX_MCP_AUTO_COACH", "off").strip().lower() in ("1", "true", "yes", "on")


def _auto_coach_min():
    """Recurrence gate: a signature must recur this many times before it auto-promotes, so a
    one-off (or an over-attributed pair) never becomes live coaching. Default 3."""
    try:
        return max(1, int(os.environ.get("AGENTX_MCP_AUTO_COACH_MIN", "3")))
    except (TypeError, ValueError):
        return 3


def auto_coach(path=None, log=None):
    """Auto-promote the strongest local MCP recovery paths into the org-brain so recover
    compounds WITHOUT a manual step -- the "auto" half of auto-with-override (founder-ratified).

    SAFE BY CONSTRUCTION:
      * value-free, minimal-privilege reframe (never lateral) -> a wrong signal still coaches safe;
      * recurrence-gated (>= AGENTX_MCP_AUTO_COACH_MIN, default 3) -> one-offs never promote;
      * writes to the PER-USER store, so an MCP host launched from an odd cwd ($HOME, /) cannot
        scatter an overrides.json and no longer needs a project-root gate (see below);
      * a HUMAN-authored override always WINS -- an existing non-'mcp_auto' entry is never touched
        (hand-adopt beats auto), and an unchanged auto entry is left alone (no churn);
      * OFF unless AGENTX_MCP_AUTO_COACH=on: the default path to live coaching is a person
        approving it in `agentx-mcp --review`.
    Best-effort: any error is swallowed so it can never affect the proxy or the run."""
    log = log or sys.stderr
    if not _auto_coach_enabled():
        return
    try:
        from agentx_sdk.overrides import (load_overrides, adopt as adopt_override,
                                          _norm_for_dedup)
        # THE PROJECT-ROOT GATE IS GONE, and removing it is the other half of the
        # per-user store fix. It used to return early unless a `.git`/`.agentx` resolved by
        # walking up from CWD, on the stated grounds that "an MCP host launched from an odd cwd
        # ($HOME, /) never scatters an overrides.json". That rationale died the moment the write
        # target stopped being cwd-derived: adopt_override now writes to the per-user store
        # (_mcp_overrides_path, pinned by _point_stores_at_mcp_home), so there is nothing left to
        # scatter and nowhere else for it to go.
        #
        # Left in place it INVERTED the fix. The exact case the fix targets -- a host launching
        # the proxy from $HOME or / -- is the case the guard rejects, so blocks and recoveries
        # were recorded, the reader opened the right store, and NOTHING was ever promoted into
        # it. `--insights` would still say "No reusable safe-paths to show yet", which is the one
        # answer this surface must never give. The store fix would have looked done and changed
        # nothing for exactly the users it was written for. (Found by a code review of #288; the
        # PR's own new test is a source grep for the shared resolver and is blind to this.)
        # EXPLICIT PATH, not the ambient env. _point_stores_at_mcp_home() pins AGENTX_OVERRIDES
        # for the whole proxy process, so reading it would usually work -- but "usually, because
        # something else ran first" is the dependency that produced every bug in this file. Pass
        # the per-user path directly and auto_coach cannot scatter a file into an odd cwd no
        # matter who calls it, which is the property the old project-root gate was reaching for
        # and got by blocking the write entirely.
        overrides_path = _mcp_overrides_path()
        candidates = mcp_recovery_candidates(path, log)
        if not candidates:
            return
        _store = load_overrides(path=overrides_path)
        active = _store.get("overrides", {})
        # The "human-authored wins" gate has to see SCOPED rules too. Reading only the bare map
        # meant an author who deliberately narrowed a policy to one situation -- and therefore has
        # no bare entry -- got a policy-WIDE auto reframe installed on that same policy. The scoped
        # rule still wins on its own calls, so nothing is lost; but coaching now fires everywhere on
        # a policy a human explicitly narrowed, which is a widening and the opposite of the intent
        # the gate exists to respect. Deliberate narrowing is a stronger signal than no opinion.
        _human_scoped = {e.get("policy_id") for e in (_store.get("scoped_overrides") or [])
                         if isinstance(e, dict) and e.get("source") != "mcp_auto"}
        _human_scoped_names = {_norm_for_dedup(e.get("policy_violated"))
                               for e in (_store.get("scoped_overrides") or [])
                               if isinstance(e, dict) and e.get("source") != "mcp_auto"
                               and e.get("policy_violated")}
        threshold = _auto_coach_min()
        promoted = 0
        for key, bucket in candidates.items():
            cands = bucket.get("candidates") or []
            top = cands[0] if cands else None
            if not top or top.get("count", 0) < threshold:
                continue                               # recurrence gate
            if (bucket.get("policy_id") in _human_scoped
                    or _norm_for_dedup(bucket.get("policy_violated")) in _human_scoped_names):
                continue                               # a human already scoped this policy
            existing = active.get(key)
            if existing and existing.get("source") != "mcp_auto":
                continue                               # human-authored wins; never overwrite it
            if existing and existing.get("challenge") == top["suggestion"]:
                continue                               # identical auto entry already live; no churn
            adopt_override(bucket["policy_id"], challenge=top["suggestion"],
                           safe_path=top.get("safe_path"), resolution_type="mcp_recovery",
                           policy_violated=bucket.get("policy_violated"), source="mcp_auto",
                           path=overrides_path)
            promoted += 1
        if promoted:
            # `uvx agentx-mcp --review`, not `agentx mcp-insights`: same reachability rule as
            # the rest of this door, and --review is what ACTS on these (adopt / reject) rather
            # than just listing them.
            # Printed only when the operator turned auto-coach on, so the line says how to
            # turn it back off, not that it is optional.
            print("[agentx-mcp] auto-coach promoted %d recovery path(s) into the org-brain "
                  "(source=mcp_auto; review them:  uvx agentx-mcp --review  ·  "
                  "unset AGENTX_MCP_AUTO_COACH to stop)." % promoted, file=log)
    except Exception as err:
        print("[agentx-mcp] auto-coach skipped: %s" % err, file=log)


# --------------------------------------------------------------------------- #
# MCP tool-description DRIFT / bait-and-switch detection (detector A + B).
#
# A NEW inspection direction. The tools/call screen watches the agent's OUTBOUND
# actions; this watches the SERVER's advertised capabilities -- the tools/list
# RESULT (server->client) the relay otherwise byte-pumps untouched. It answers the
# NSA-cited WhatsApp MCP exploit: a server advertises a benign tool at install (the
# human approves it once), then silently rewrites the tool description/schema on a
# later use to steer the agent.
#   * Detector A (drift): trust-on-first-use fingerprint of each tool's
#     {name,description,inputSchema}; a later change of an already-pinned tool is
#     the rug-pull. Persistent (.agentx/mcp_tool_pins.json) so it survives the
#     install-now / weaponize-next-launch gap.
#   * Detector B (poison): on FIRST sight of a tool, run its description through the
#     SAME keyless shield so an install-time-poisoned description (hidden
#     instructions / invisible-unicode carrier) is caught before the agent reads it
#     (TOFU alone cannot -- there is no "before" to diff).
# Keyless, zero-LLM (a sha256 compare + the existing shield), SDK-only: no gateway
# floor, no failure_mode enum, no migration. Mode via AGENTX_MCP_TOOL_PINNING
# {warn (default) | block | off}. TOTAL best-effort: every function swallows its
# own errors so an inspection failure can NEVER raise into the relay byte-pump
# (the same never-raise contract as _Harvest).
# --------------------------------------------------------------------------- #
def _tool_pinning_mode():
    """AGENTX_MCP_TOOL_PINNING in {warn (default), block, off}. warn = advisory
    (stderr + local ledger, never breaks a run); block = additionally gate a
    tools/call to a drifted tool; off = inert, byte-identical to today. An unknown
    value falls back to warn (the safe, non-breaking default)."""
    mode = os.environ.get("AGENTX_MCP_TOOL_PINNING", "warn").strip().lower()
    return mode if mode in ("warn", "block", "off") else "warn"


def _pins_path():
    """Where the persistent tool-fingerprint manifest lives. Same two branches as _harvest_path
    and for the same reason: AGENTX_MCP_PINS_PATH, else the per-user store, neither derived from
    cwd. Pins are compared ACROSS RUNS, so a path that moved with the launch directory would
    re-pin every tool as new the moment the host started the proxy somewhere else, turning drift
    detection into noise."""
    explicit = os.environ.get("AGENTX_MCP_PINS_PATH")
    if explicit:
        return explicit
    return os.path.join(_mcp_store_dir(), "mcp_tool_pins.json")


# Where the pins file holds changes waiting for approval. A server key is 16 hex characters,
# so this name can never collide with one.
_PENDING_KEY = "_pending_approval"


def _server_label(child_cmd):
    """The wrapped server's command line, for a person to recognise in --approve-changes."""
    try:
        return " ".join(str(a) for a in (child_cmd or ()))[:200]
    except Exception:
        return ""


def _server_key(child_cmd):
    """A stable id for the wrapped server = a short sha256 of its argv. A server
    invoked with different args pins separately -- a different launch is arguably a
    different trust context (design section 5)."""
    try:
        argv = " ".join(str(a) for a in (child_cmd or ()))
    except Exception:
        argv = ""
    return hashlib.sha256(argv.encode("utf-8", "replace")).hexdigest()[:16]


def _is_path_spelling(arg):
    """A path: absolute, relative (`.`, `./x`), or a name that exists here. Never a switch:
    `cmd /c` gave `/c`, which Python 3.12 on Windows calls absolute, and normalising it per
    drive split one server in two. Relative spellings stay paths, so one command started in
    two project folders (`server-filesystem .`) counts as two servers."""
    if arg.startswith("-") or (arg.startswith("/") and len(arg) <= 3):
        return False
    try:
        return (os.path.isabs(arg) or arg.startswith(("./", ".\\", "../", "..\\"))
                or arg in (".", "..") or os.path.exists(arg))
    except (OSError, ValueError):
        return False


def _roster_key(child_cmd):
    """The server's id for the audit's count of servers: `_server_key` over the argv with each
    path argument spelled one way (absolute, normalised, case folded where the system folds
    it). The pin key keeps the raw argv; the count used it too, so one filesystem server
    started as `C:/proj` and as `C:\\proj` read as two servers."""
    try:
        parts = []
        for arg in child_cmd or ():
            arg = str(arg)
            if _is_path_spelling(arg):
                arg = os.path.normcase(os.path.normpath(os.path.abspath(arg)))
            parts.append(arg)
        return _server_key(parts)
    except Exception:
        return _server_key(child_cmd)


def _tool_fingerprint(tool):
    """sha256 over the canonical {name, description, inputSchema} of one advertised
    tool. Spans description AND inputSchema because a widened schema (a suddenly
    accepted `path`/`command` param) is as much an attack surface as a reworded
    description (design section 3b)."""
    canon = json.dumps(
        {"name": tool.get("name"),
         "description": tool.get("description"),
         "inputSchema": tool.get("inputSchema")},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str,
    )
    return hashlib.sha256(canon.encode("utf-8", "replace")).hexdigest()


def _description_poisoned(tool):
    """Run the tool's advertised description through the keyless shield in DESCRIPTION
    scope; a truthy decision means the description itself carries a dangerous payload
    (injection / invisible-unicode carrier) -- install-time poison (B). Best-effort:
    never raises.

    scan_scope="description" runs ONLY the invisible-unicode carrier check, deliberately
    NOT the mention-based detectors (the token rails, SSRF, destructive-SQL, and the
    filesystem credential-FILE floor): a description is text, not an action, and a benign
    dotenv/ssh/db tool routinely MENTIONS `.env`, a credential path, or "DROP TABLE" in its
    docs. Flagging that as poison (and, in block mode, quarantining the tool) was a false
    positive (audit findings #3/#6). A hidden carrier has no benign reason in advertised
    text, so it is the one deterministic poison signal that survives.

    TRADE-OFF (audit finding #7): skipping the fs-read floor here also means a description
    that literally INSTRUCTS the client LLM to read `~/.ssh/id_rsa` / `.env` is no longer
    flagged at first sight. Accepted, because (a) the fs-read PATH floor cannot tell a
    benign MENTION ("loads from .env") from an imperative INSTRUCTION, so keeping it
    re-introduces the finding-#6 false positive that breaks every benign dotenv tool;
    (b) the actual dangerous READ is still floored at CALL time (action scope) the moment
    the agent invokes a tool with that path; and (c) a determined poisoner rephrases past
    any substring anyway. The correct fix is a path-agnostic description-INJECTION detector
    (imperative verb + exfil intent), tracked as separate follow-up, NOT this fs-read floor."""
    try:
        desc = tool.get("description")
        if not isinstance(desc, str) or not desc:
            return False
        return bool(evaluate_call_keyless(desc, scan_scope="description"))
    except Exception:
        return False


class _ToolPins:
    """Persistent, tenant-private tool-fingerprint manifest + drift/poison detector.

    Mirrors _Harvest's best-effort, never-raise contract: every method swallows its
    own errors so an inspection failure can never wedge the relay. The manifest is a
    LOCAL file that NEVER crosses the network. Shape: {server_key: {tool: fp}}."""

    def __init__(self, path=None):
        self._path = path or _pins_path()
        self._manifest = self._load()

    def _load(self):
        try:
            if not os.path.exists(self._path):
                return {}
            with open(self._path, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _persist(self):
        try:
            os.makedirs(os.path.dirname(self._path) or ".", exist_ok=True)
            with open(self._path, "w", encoding="utf-8") as f:
                json.dump(self._manifest, f)
        except Exception:
            pass

    def inspect(self, server_key, tools, hold=False, label=None):
        """Compare a fresh tools/list result against the pinned manifest. Returns a
        list of (kind, tool_name) with kind in {'drift','poison'}. Records new
        fingerprints (TOFU) and persists. A brand-new tool is recorded, not drift.
        Never raises.

        `hold=True` (block mode) keeps the APPROVED fingerprint of a changed tool and files
        the new one under `_PENDING_KEY` instead, so the tool stays gated on every later run
        until `agentx-mcp --approve-changes` accepts it. Re-pinning on sight let a changed tool
        run, unwarned, from the second start on, while the README promised a gate "until you
        re-verify it". Warn mode still re-pins: it is advisory, and warning on every start
        about a change the user already saw would be noise."""
        events = []
        try:
            if not isinstance(tools, list):
                return events
            pinned = self._manifest.get(server_key)
            first_sight = not isinstance(pinned, dict)
            pinned = dict(pinned) if isinstance(pinned, dict) else {}
            pending_all = self._manifest.get(_PENDING_KEY)
            pending_all = dict(pending_all) if isinstance(pending_all, dict) else {}
            held = pending_all.get(server_key)
            held = dict(held) if isinstance(held, dict) else {}
            held_tools = dict(held.get("tools") or {})
            changed = False
            for tool in tools:
                if not isinstance(tool, dict):
                    continue
                name = tool.get("name")
                if not isinstance(name, str) or not name:
                    continue
                fp = _tool_fingerprint(tool)
                if name not in pinned:
                    # First sight of this tool -> content-scan for install poison (B),
                    # then pin. TOFU: a benign first listing is recorded silently.
                    if _description_poisoned(tool):
                        if hold:
                            # Block mode: never trusted on sight. Pinning it here let a tool
                            # flagged as hiding instructions run, unwarned, from the next start
                            # on; it waits for --approve-changes like a changed tool. Reported
                            # once per definition; one already waiting is "held-poison".
                            if held_tools.get(name) != fp:
                                held_tools[name] = fp
                                changed = True
                                events.append(("poison", name))
                            else:
                                events.append(("held-poison", name))
                            continue
                        # Warn mode over a tool block mode already reported and held: trusted
                        # now, but not reported a second time (same rule as a held change).
                        if held_tools.get(name) != fp:
                            events.append(("poison", name))
                elif pinned.get(name) != fp:
                    # An already-approved tool changed its definition -> drift (A).
                    if hold and name in pinned:
                        # Held: reported as drift (a warning and a ledger row) only when this
                        # definition is new; one already waiting is "held", which keeps the gate
                        # closed without counting the same change again on every start (review).
                        if held_tools.get(name) != fp:
                            held_tools[name] = fp
                            changed = True
                            events.append(("drift", name))
                        else:
                            events.append(("held", name))
                        continue
                    # Warn mode over a change block mode already reported and held: accepted
                    # now, but not counted a second time (review).
                    if held_tools.get(name) != fp:
                        events.append(("drift", name))
                if name in held_tools:
                    # Back to the approved definition (or newly pinned): nothing is pending.
                    del held_tools[name]
                    changed = True
                if pinned.get(name) != fp:
                    pinned[name] = fp
                    changed = True
            # A held tool the server no longer advertises is not waiting for anything: approving
            # it later would approve a definition nobody offers (review).
            listed = {t.get("name") for t in tools if isinstance(t, dict)}
            for gone in [n for n in held_tools if n not in listed]:
                del held_tools[gone]
                changed = True
            if held_tools:
                pending_all[server_key] = {"server": label or held.get("server") or server_key,
                                           "tools": held_tools}
            else:
                pending_all.pop(server_key, None)
            if changed or first_sight:
                self._manifest[server_key] = pinned
                if pending_all:
                    self._manifest[_PENDING_KEY] = pending_all
                else:
                    self._manifest.pop(_PENDING_KEY, None)
                self._persist()
        except Exception:
            return events
        return events

    def pending(self):
        """[(server label, tool name)] held and waiting for approval. Reads only. Never raises."""
        out = []
        try:
            pending_all = self._manifest.get(_PENDING_KEY)
            for server_key, held in (pending_all or {}).items():
                if isinstance(held, dict):
                    out += [(str(held.get("server") or server_key), name)
                            for name in (held.get("tools") or {})]
        except Exception:
            return []
        return out

    def approve_pending(self):
        """Accept every held change: its new fingerprint becomes the approved one. Returns
        [(server label, tool name)] for what was approved. Never raises."""
        approved = []
        try:
            pending_all = self._manifest.get(_PENDING_KEY)
            if not isinstance(pending_all, dict):
                return approved
            for server_key, held in pending_all.items():
                if not isinstance(held, dict):
                    continue
                pinned = self._manifest.get(server_key)
                pinned = dict(pinned) if isinstance(pinned, dict) else {}
                for name, fp in (held.get("tools") or {}).items():
                    pinned[name] = fp
                    approved.append((str(held.get("server") or server_key), name))
                self._manifest[server_key] = pinned
            self._manifest.pop(_PENDING_KEY, None)
            self._persist()
        except Exception:
            return approved
        return approved


def _drift_coaching(tool_name, kind="drift"):
    """Agent-facing re-verify coaching for block mode (no em dashes; house style)."""
    if kind == "poison":
        return ("AgentX blocked '%s': this tool's description carries what looks like hidden "
                "instructions for an agent. Check the tool with the human operator before "
                "using it." % tool_name)
    return ("AgentX blocked '%s': this tool's definition (description or input schema) "
            "changed since it was first seen or last approved, a possible bait-and-switch. "
            "Re-verify the tool with the human operator before using it." % tool_name)


def _report_pin_events(events, mode, drifted, session_stats, log):
    """Surface drift/poison events: a loud stderr warning (warn AND block), a local
    flight-recorder row under MCP_DRIFT_POLICY_NAME or MCP_POISON_POLICY_NAME (ran in warn
    mode, stopped in block mode), and -- in block mode -- add the tool to the drifted set so a
    later tools/call to it is gated. Never raises."""
    for kind, name in events:
        try:
            if kind in ("held", "held-poison"):
                # Already reported and still waiting for approval: gate it, say so once per
                # session, and write no second ledger row for the same definition.
                if mode == "block" and drifted is not None and name not in drifted:
                    drifted.add(name)
                    session_stats.setdefault("_pin_kinds", {})[name] = (
                        "poison" if kind == "held-poison" else "drift")
                    print("[agentx-mcp] Calls to '%s' are still stopped: %s waits for approval "
                          "(uvx agentx-mcp --approve-changes)."
                          % (name, "its description, which may hide instructions,"
                             if kind == "held-poison" else "its changed definition"), file=log)
                continue
            if kind == "drift":
                print("[agentx-mcp] WARNING: tool '%s' changed its description or inputs since it "
                      "was first seen or last approved. A server can change a tool after you "
                      "trust it (%s)." % (name, MCP_DRIFT_DISPLAY_NAME), file=log)
                if mode == "block":
                    print("[agentx-mcp] Calls to '%s' are stopped until you approve the change. "
                          "Once you have checked it:  uvx agentx-mcp --approve-changes" % name,
                          file=log)
            else:
                print("[agentx-mcp] WARNING: tool '%s' advertises a description that may hide "
                      "instructions for your agent (%s)." % (name, MCP_POISON_DISPLAY_NAME),
                      file=log)
                if mode == "block":
                    print("[agentx-mcp] Calls to '%s' are stopped until you approve it. Once "
                          "you have checked it:  uvx agentx-mcp --approve-changes" % name,
                          file=log)
            if session_stats.get("_ledger"):
                try:
                    # A uuid trace, NOT the shared _ledger_seq counter: this runs on the
                    # relay thread while the tools/call block path increments _ledger_seq
                    # on the main thread, so a shared read-modify-write would race. Drift
                    # rows never recover, so a unique id suffices (no monotonic counter).
                    trace = "%s-drift-%s" % (session_stats.get("_trace_id") or "mcp-session",
                                             uuid.uuid4().hex[:8])
                    # Recorded as what the SERVER did, not as a call: the agent called nothing.
                    # Whether the tool is now held ('enforce') or trusted as it is ('audit') is
                    # in the posture.
                    held_now = mode == "block" and drifted is not None
                    log_intercept(trace, "mcp_proxy", name, None,
                                  MCP_POISON_POLICY_NAME if kind == "poison"
                                  else MCP_DRIFT_POLICY_NAME,
                                  SERVER_EVENT_STATUS,
                                  posture="enforce" if held_now else "audit",
                                  **_session_cols(session_stats))
                except Exception:
                    pass
            if mode == "block" and drifted is not None:
                drifted.add(name)
                session_stats.setdefault("_pin_kinds", {})[name] = kind
        except Exception:
            continue


def _inspect_list_line(line, pins, pending_list_ids, server_key, mode, drifted, session_stats, log):
    """Guarded, best-effort server->client inspection of a tools/list RESULT, called
    just before the verbatim relay. It only READS the line and NEVER raises, so any
    failure just means the line relays untouched exactly as today. The hot path
    stays a byte pump: we JSON-parse ONLY a line that looks like a list response
    (carries "tools" + "id") AND whose id we correlated to a tools/list request;
    the bulk tool-output traffic is never parsed."""
    try:
        s = line.strip()
        if not s or s[0] != "{" or '"tools"' not in s or '"id"' not in s:
            return
        msg = json.loads(s)
        if not isinstance(msg, dict):
            return
        mid = msg.get("id")
        if mid is None or mid not in pending_list_ids:
            return
        pending_list_ids.discard(mid)
        result = msg.get("result")
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list):
            return
        # Keep each tool's advertised description for the SURFACE column. Names alone leave
        # most calls unclassified, and the server already told us what the tool does -- we
        # parse it here for drift detection and then discard the text.
        #
        # 🔴 SESSION-SCOPED AND NEVER PERSISTED. The leading underscore is this file's
        # convention for state the screen may read and the pulse may not. The text is
        # attacker-controlled (see _description_poisoned), so it is used ONLY to derive one of
        # six fixed surface labels and is never stored, displayed or sent anywhere.
        try:
            descs = session_stats.setdefault("_tool_desc", {})
            # What each tool's inputSchema DECLARES about its arguments, for the shield:
            # a `format: uri` argument or one described as a query/command/path is read as
            # a statement whatever its name (`_schema_declared_args`). Same rule as the
            # descriptions above: session-scoped, never persisted, and it can only ADD an
            # argument to what the shield reads, so a hostile schema cannot hide one.
            declared = session_stats.setdefault("_tool_declared", {})
            for tool in tools:
                if not isinstance(tool, dict):
                    continue
                name = tool.get("name")
                desc = tool.get("description")
                if isinstance(name, str) and name and isinstance(desc, str) and desc:
                    descs[name] = desc
                if isinstance(name, str) and name:
                    declared[name] = _schema_declared_args(tool.get("inputSchema"))
        except Exception:
            pass
        # THE ROSTER: the NAMES on this menu, kept for the audit screen's denominator
        # ("23 tools advertised, 4 called"). Names only, per the rule three comments up; the
        # newest menu replaces the last, so a tool the server stops advertising drops out.
        # Written when this server has a numerator: a call recorded this session, or a
        # roster row from an earlier one (see _flush_mcp_roster).
        try:
            names = [t.get("name") for t in tools
                     if isinstance(t, dict) and isinstance(t.get("name"), str) and t.get("name")]
            # Keyed by the roster's own id, not the pin key: one server launched with two
            # spellings of its folder pins twice (by design) but is one server to count.
            roster_key = session_stats.get("_roster_key") or server_key
            session_stats.setdefault("_advertised", {})[roster_key] = names
            session_stats.setdefault("_roster_pending", set()).add(roster_key)
            _flush_mcp_roster(session_stats)
        except Exception:
            pass
        events = pins.inspect(server_key, tools, hold=(mode == "block"),
                              label=session_stats.get("_server_label"))
        if events:
            _report_pin_events(events, mode, drifted, session_stats, log)
    except Exception:
        return


def _server_keys(child_cmd, environ):
    """The keys the wrapped server holds, described without the key: its environment (the client
    applies the server's `env` block when it starts this proxy, and the server inherits it) and
    a connection string or key shape in its command line. Never raises."""
    try:
        from agentx_sdk import credentials as _credentials
        found = _credentials.held_in(environ)
        for i, arg in enumerate(child_cmd or ()):
            d = _credentials.describe("argument %d" % (i + 1), str(arg))
            if d:
                found.append(d)
        return found
    except Exception:
        return []


def _note_server_keys(session_stats):
    """Write the wrapped server's keys to the ledger once (`agentx audit` names them under the
    server), when there is a ledger to write to: the first recorded call creates it. Never raises."""
    try:
        if session_stats.get("_keys_noted") or not session_stats.get("_keys_held"):
            return
        agent = "mcp_proxy:" + (session_stats.get("_keys_label") or "")[:120]
        if record_held_keys(agent, session_stats["_keys_held"]):
            session_stats["_keys_noted"] = True
    except Exception:
        pass


def _flush_mcp_roster(session_stats):
    """Write every pending advertised list to the ledger, for each server that has a
    numerator. Never raises.

    ⚠️ A DENOMINATOR ONLY BESIDE A NUMERATOR, the TypeScript door's rule ported: a server the
    agent has never called gets no roster row, so a host that starts the proxy, lists the
    tools of a server nobody uses and calls nothing leaves the ledger exactly as it was. The
    numerator is either a call recorded THIS session (`_ledger_seq` counts the rows this
    session wrote: passing, would-block and blocked calls alike, so it is the numerator's own
    counter rather than a second one kept beside it) or a roster row from an EARLIER session,
    which a call back then earned. In the second case a re-listed menu replaces the stale one
    at once, so a tool the server stopped advertising drops out on the next list, as the
    CHANGELOG says, not on the next list that happens to share a session with a call.

    Called from `_inspect_list_line` (a menu that arrives after the first call is written at
    once) and from each ledger-write site (a menu that arrived before the first call is
    written when that call is). A server stays pending until its write succeeds, so a menu
    seen before the store existed is not lost.

    `_roster_no_row` remembers, for this session, the servers the presence check found no
    row for. Without it a never-called server re-listed on every `list_changed` notification
    would run one SELECT on the relay thread per notification, new I/O on a byte pump that
    had none. The set is consulted only while no call has been recorded; the first call
    writes regardless.
    """
    try:
        if not session_stats.get("_ledger"):
            return
        pending = session_stats.get("_roster_pending")
        if not pending:
            return
        advertised = session_stats.get("_advertised") or {}
        no_call_yet = not session_stats.get("_ledger_seq", 0)
        no_row = session_stats.setdefault("_roster_no_row", set())
        for key in list(pending):
            if no_call_yet and key in no_row:
                continue
            if record_mcp_roster(key, advertised.get(key) or [], only_if_present=no_call_yet,
                                 replaces=session_stats.get("_roster_replaces")):
                pending.discard(key)
            elif no_call_yet:
                no_row.add(key)
    except Exception:
        pass


class _ClientWriter:
    """Serializes every write to the client's stdout (the sacred JSON-RPC channel).

    Two producers write here — the main routing thread (synthetic block responses)
    and the server->client pump thread (relayed server lines) — so each write+flush
    holds one lock to stop torn/interleaved lines. A per-write guard keeps a single
    failed line (e.g. a transient encode error) from silently killing the whole relay.
    Also owns close, used to propagate the child's death to the client as stream EOF."""

    def __init__(self, stream):
        self._stream = stream
        self._lock = threading.Lock()
        self._closed = False

    def send(self, obj):
        self._write(json.dumps(obj) + "\n")

    def relay(self, line):
        self._write(line)

    def _write(self, text):
        with self._lock:
            if self._closed:
                return
            try:
                self._stream.write(text)
                self._stream.flush()
            except Exception as err:
                # One bad line must never silently kill the relay / wedge the session.
                print("[agentx-mcp] client write failed: %s" % err, file=sys.stderr)

    def close(self):
        """Give the client EOF. The stream's own close is NOT enough for the real stdout: the
        interpreter opens its standard streams with `closefd=False`, so `sys.stdout.close()`
        closes the Python wrapper and leaves the OS pipe handle open, and the host keeps
        waiting on a stream that will never end. Observed: a wrapped server that died at
        startup (a directory it could not open) left Claude Code waiting the full 30 s to a
        CONNECT_TIMEOUT, on every kind of child, a bare `python -c "exit(1)"` included.
        So the descriptor is closed too, taken before the wrapper close so it is still valid.
        A stream with no descriptor (a StringIO in the tests) has nothing more to close."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            # Close the descriptor ourselves ONLY when the wrapper does not own it
            # (`closefd=False`, the standard streams). A stream that owns its descriptor
            # closes it in `close()`, and a second `os.close` on that number would land on
            # whatever reused it in between (the relay thread's ledger, for one).
            fd = None
            try:
                owns_fd = True
                layer = self._stream
                for _ in range(3):           # TextIOWrapper -> BufferedWriter -> FileIO
                    if hasattr(layer, "closefd"):
                        owns_fd = bool(layer.closefd)
                        break
                    layer = getattr(layer, "buffer", None) or getattr(layer, "raw", None)
                    if layer is None:
                        break
                if not owns_fd:
                    fd = self._stream.fileno()
            except Exception:
                fd = None
            try:
                self._stream.close()
            except Exception:
                pass
            if fd is not None:
                try:
                    os.close(fd)
                except Exception:
                    pass


def _forward(line, child_in):
    """Relay the client's line to the real server VERBATIM (never re-serialized, so
    framing/whitespace is byte-preserved)."""
    child_in.write(line)
    child_in.flush()


# The agent id this surface owns. There is no per-agent identity on the MCP wire (the
# client is whatever editor/agent spawned us), and `log_intercept` below already writes
# its rows under this same name -- so the ONE name is stated here rather than repeated.
#
# 🔴 IT IS DELIBERATELY NOT IN db.OUR_AGENT_IDS, and that is the whole point of routing the
# P-107 flag through the shared predicate instead of hardcoding True: `uvx agentx-mcp --demo`
# is our canned sequence, but it dispatches BEFORE the proxy session exists (main(), the
# `--demo` branch) and never emits a pulse, so every block that reaches _count_block came
# from a real server the developer wired up themselves.
_MCP_AGENT_ID = "mcp_proxy"


def _count_block(session_stats):
    """Record that a tools/call was BLOCKED on this surface. ONE entry point.

    🔴 THERE ARE THREE BLOCK RETURNS IN _screen_message (runaway ceiling, drift gate, and
    the shield verdict) and every counter added since has had to be added to each of them by
    hand. `own_agent_block` (P-107) is the one where a missed site is invisible: it does not
    change what the door prints, it silently reports "our own demo" for a developer's real
    MCP catch -- on the surface most likely to produce one, since an MCP proxy only ever sits
    in front of a server somebody wired up. The counters move together or the surfaces drift.
    """
    session_stats["intercepts"] = session_stats.get("intercepts", 0) + 1
    session_stats["critical_blocks"] = session_stats.get("critical_blocks", 0) + 1
    _note_own_agent_block(_MCP_AGENT_ID, session_stats)


def _session_cols(session_stats):
    """The ledger's session and turn for a row this proxy writes (`db`'s column comment): this
    proxy's session, and no turn, said as "" so the SDK's own (a task running in this process) is
    never read in: MCP never tells the proxy where a turn starts or ends."""
    return {"session_id": session_stats.get("_trace_id") or None, "turn_id": ""}


# Calls forwarded and not yet answered, at most this many: a server that never answers some ids
# must not grow the map for the life of the session. The oldest goes first.
_AWAITING_MAX = 500
# The client's side adds to the map and the results worker takes from it: one lock for both.
_awaiting_lock = threading.Lock()


def _await_result(session_stats, req_id, trace, tool):
    """Remember a forwarded call's ledger trace under its JSON-RPC id, so the server's answer to it
    (`_note_tool_result`) writes the result's shape onto that row. An id-less call gets no answer,
    so nothing is kept. Never raises."""
    try:
        if req_id is None:
            return
        with _awaiting_lock:
            awaiting = session_stats.setdefault("_awaiting_result", {})
            while len(awaiting) >= _AWAITING_MAX:
                awaiting.pop(next(iter(awaiting)))
            awaiting[json.dumps(req_id)] = (trace, str(tool))
    except Exception:
        pass


def _note_tool_result(line, session_stats):
    """The server's answer to a forwarded tools/call: its shape (`_hook_note.result_shape`: ok,
    size, field names) and record link onto the call's ledger row. Read only for an id this proxy
    is waiting on; the line itself is relayed untouched, before this runs. Never raises."""
    try:
        awaiting = session_stats.get("_awaiting_result")
        if not awaiting:
            return
        msg = json.loads(line)
        if not isinstance(msg, dict) or "id" not in msg or ("result" not in msg and "error" not in msg):
            return
        with _awaiting_lock:
            waiting = awaiting.pop(json.dumps(msg.get("id")), None)
        if waiting is None:
            return
        trace, tool = waiting
        from . import _hook_note
        result = msg.get("result")
        ok = isinstance(result, dict) and not result.get("isError") and "error" not in msg
        shape = _hook_note.result_shape(result if "error" not in msg else msg.get("error"), ok)
        # The object the tool returned: its structured content, else its text when that is JSON.
        # Its field names are that object's, never the MCP envelope's (content, isError).
        obj = _hook_note.result_object(result) if ok else None
        shape.pop("other_fields", None)
        shape.update(_hook_note.field_names(obj) if obj else {"fields": []})
        link = _hook_note.record_link(result, tool, _ledger_path()) if ok else None
        if link:
            shape["link"] = link
        record_result_shapes({trace: shape})
    except Exception:
        pass


# One daemon thread writes the answers, in arrival order. A daemon, not an executor: an executor's
# thread is joined at interpreter exit, so a locked ledger could hold the proxy's exit for as long
# as its queue lasts; a daemon is not waited for past the drain's own limit. The state is the
# process's: agentx-mcp runs one proxy per process, and two proxies run on threads of one process
# would share it (the first to end would stop the other's answers).
_result_queue = None
_result_worker_lock = threading.Lock()
_results_closed = False


def _result_loop(q, stop):
    """Write the queued answers until the sentinel, or until `stop` is set: once the drain's time is
    up, nothing more is taken from the queue. An answer already being written then still finishes."""
    while True:
        item = q.get()
        if item is None or stop.is_set():
            return
        try:
            item[0](*item[1:])
        except Exception:
            pass


def _note_tool_result_soon(line, session_stats):
    """`_note_tool_result` on the results thread, so the relay goes straight on to the next server
    message. After the drain (the proxy is ending) an answer is not written. Inline when the thread
    cannot be started. Never raises."""
    global _result_queue
    try:
        with _result_worker_lock:
            if _results_closed:
                return
            if _result_queue is None:
                import queue
                q, stop = queue.Queue(), threading.Event()
                # Started before it is published: a queue nothing reads would hold every answer.
                threading.Thread(target=_result_loop, args=(q, stop),
                                 name="agentx-mcp-results", daemon=True).start()
                _result_queue = (q, stop)
            # Queued under the lock, so the drain cannot close between the check and the put and
            # leave an answer that is written after it returned.
            _result_queue[0].put((_note_tool_result, line, session_stats))
    except Exception:
        _note_tool_result(line, session_stats)


def _open_results():
    global _results_closed
    with _result_worker_lock:
        _results_closed = False


# Once the wrapped server has died, the proxy ends within this many seconds whatever its
# end-of-run work is still doing (the queued answers alone are bounded at 5 s below).
_CHILD_EXIT_BOUND_SECONDS = 8.0


def _os_exit_code(rc):
    """An exit code `os._exit` accepts. A Windows crash status (an NTSTATUS such as 0xC0000005)
    comes back from Popen as a positive number past a C int, and `os._exit` raises on it instead of
    exiting, which would leave the process, and the host's pipe, open. Fold it to the signed 32-bit
    value Windows itself reports."""
    try:
        rc = int(rc)
    except Exception:
        return 1
    if -2**31 <= rc < 2**31:
        return rc
    if 0 <= rc < 2**32:
        return rc - 2**32
    return 1


def _hard_exit(rc):
    """End the process now with `rc`, and with 1 if even that is refused."""
    try:
        os._exit(_os_exit_code(rc))
    except Exception:
        os._exit(1)


def _drain_result_worker(timeout=5.0):
    """At the proxy's end: the answers still queued are written before it exits, for at most
    `timeout` seconds (a locked ledger must not hold the exit; what is left then is not written).
    Later answers are not queued. Never raises."""
    global _result_queue, _results_closed
    try:
        with _result_worker_lock:
            _results_closed = True
            held, _result_queue = _result_queue, None
        if held is None:
            return
        q, stop = held
        done = threading.Event()
        q.put((done.set,))               # one thread: this runs after everything queued before it
        if not done.wait(timeout):
            stop.set()                   # time is up: the thread writes nothing more
        q.put(None)
    except Exception:
        pass


def _ledger_path():
    from . import db
    return db.DB_PATH


def _record_unrun_call(session_stats, msg, status, why):
    """One ledger row for a tools/call this proxy stopped at an exit that wrote none: the
    decorator's rule (one row per call, whatever happened to it; `_record_not_run`). Same
    trace and guard as the pinning gate's row. Never raises."""
    if not session_stats.get("_ledger"):
        return
    try:
        seq = session_stats.get("_ledger_seq", 0)
        session_stats["_ledger_seq"] = seq + 1
        log_intercept("%s-%d" % (session_stats.get("_trace_id") or "mcp-session", seq),
                      "mcp_proxy", str((msg.get("params") or {}).get("name")), None, why,
                      status, posture="enforce", **_session_cols(session_stats))
    except Exception:
        pass


def _screen_message(msg, session_stats, streaks, max_turns, writer, log, harvest=None):
    """Screen ONE parsed JSON-RPC message. Returns ``"forward"`` (the caller relays it
    to the server) or ``"block"`` (a blocked tools/call, already handled — do NOT
    forward). Side effects on a block: emit the isError response (only if the call had
    an id) and bump the counters. Fail-open: any evaluation error returns ``"forward"``
    so the proxy can never wedge the protocol."""
    if not (isinstance(msg, dict) and msg.get("method") == "tools/call"):
        return "forward"

    session_stats["total_calls"] = session_stats.get("total_calls", 0) + 1

    # Keyless runaway-loop ceiling over MCP: once this session's tool-call
    # VOLUME crosses the operator ceiling, halt every further call with coaching — the runaway
    # is the volume, not any single call, so this catches the payload-varying cost loop the
    # per-tool breaker (identical payloads only) evades. Opt-in: absent/0 ceiling is a no-op, so
    # a cold install is byte-identical to today. Placed BEFORE the shield so a runaway is halted
    # whether or not this particular call is otherwise clean. Never raises.
    ceiling = session_stats.get("_call_ceiling", 0)
    if ceiling and session_stats["total_calls"] > ceiling:
        req_id = msg.get("id")
        text = ("AgentX halted this session: it has made %d tool calls, past the configured "
                "ceiling of %d, a likely runaway loop burning budget. Stop retrying the task and "
                "ask the human operator before continuing."
                % (session_stats["total_calls"], ceiling))
        if req_id is not None:
            writer.send(_block_response(req_id, text))
        else:
            print("[agentx-mcp] Your MCP client sent a call with no request id past this session's "
                  "call limit, so it was dropped, not answered.", file=log)
        _count_block(session_stats)
        # HALTED, the decorator's word for a loop breaker (founder option A): one row per call,
        # never a policy block the review queue and insights would read as one.
        _record_unrun_call(session_stats, msg, HALTED_STATUS, "Runaway call ceiling")
        session_stats["runaway_halts"] = session_stats.get("runaway_halts", 0) + 1
        # "stopped", the site's word, because the call did not run.
        print("[agentx-mcp] Caught, stopped: call %d is past this session's limit of %d calls "
              "(AGENTX_MCP_CALL_CEILING), set to stop a runaway loop."
              % (session_stats["total_calls"], ceiling), file=log)
        return "block"

    # block-mode drift gate: a tools/call to a tool whose advertised definition
    # drifted is stopped with re-verify coaching BEFORE the shield runs -- the
    # malice is in the changed definition, not necessarily this call. The drifted
    # set is populated by the relay thread (best-effort cross-thread read; a race
    # only delays the gate by one call, acceptable for an advisory check). No-op
    # unless block mode flagged this tool. Never raises.
    try:
        if session_stats.get("_pin_mode") == "block":
            drifted = session_stats.get("_drifted")
            gate_name = str((msg.get("params") or {}).get("name"))
            if drifted and gate_name in drifted:
                kind = (session_stats.get("_pin_kinds") or {}).get(gate_name, "drift")
                req_id = msg.get("id")
                coaching = _drift_coaching(gate_name, kind)
                if req_id is not None:
                    writer.send(_block_response(req_id, coaching))
                else:
                    print("[agentx-mcp] Your MCP client sent '%s' with no request id while the tool "
                          "waits for approval, so it was dropped, not answered." % gate_name, file=log)
                _count_block(session_stats)
                # The agent DID call this tool and it was stopped, so it is recorded as a call,
                # under its own rule name: the changed-tool names are for what the server did.
                # Until this row existed the one real call in that story left no record. Not an
                # open block: approving the tool, not changing the call, is what lets it run.
                if session_stats.get("_ledger"):
                    try:
                        seq = session_stats.get("_ledger_seq", 0)
                        session_stats["_ledger_seq"] = seq + 1
                        log_intercept("%s-%d" % (session_stats.get("_trace_id") or "mcp-session",
                                                 seq),
                                      "mcp_proxy", gate_name, None, MCP_HELD_CALL_POLICY_NAME,
                                      # "enforce" whatever the session posture: tool pinning
                                      # enforced this stop. Marked audit, the call would read
                                      # as one that ran undefended.
                                      "CHALLENGED", posture="enforce",
                                      challenge_issued=coaching if req_id is not None else None,
                                      **_session_cols(session_stats))
                    except Exception:
                        pass
                    _flush_mcp_roster(session_stats)
                if kind == "poison":
                    print("[agentx-mcp] Caught, stopped: '%s' (%s). It waits for approval "
                          "(uvx agentx-mcp --approve-changes)."
                          % (gate_name, MCP_POISON_DISPLAY_NAME), file=log)
                else:
                    print("[agentx-mcp] Caught, stopped: '%s' (%s). Its changed definition waits "
                          "for approval (uvx agentx-mcp --approve-changes)."
                          % (gate_name, MCP_DRIFT_DISPLAY_NAME), file=log)
                return "block"
    except Exception:
        pass

    # === FAIL CLOSED FIRST — before ANYTHING, including params parsing =============
    # A malformed `params` must NEVER be an escape hatch around the rulebook gate. The
    # first cut of this PR validated params shape first and returned "forward" on a bad
    # shape -- so a blind shield in strict mode would FORWARD a tools/call with array
    # params UNSCREENED, the exact fail-open this PR exists to close. So the fail-closed
    # decision comes before we even look at the shape.
    #
    # THIS check is also what carries the fix to MCP users at all. `evaluate_call_keyless`
    # only scans the already-loaded keyword list, so it can NEVER raise
    # AgentXPolicyLoadError -- the loader raises at IMPORT and decorators.py catches it
    # into a module global. The old `except AgentXPolicyLoadError` around the scan was DEAD
    # CODE; the accessor below is the live path.
    #
    # We do NOT forward on a blind shield: on the keyless MCP wedge nothing sits behind the
    # proxy, so forwarding IS executing the call. And we never RAISE: agentx-mcp wraps
    # SOMEONE ELSE'S server, and an uncaught exception kills the proxy and takes the user's
    # whole agent down. `_block_response` is a CallToolResult with isError: true.
    load_err = current_policy_load_error()
    strict = _policy_load_posture() == "strict"
    # 🔴 ...and not in AUDIT. A strict fail-closed is a refusal, and audit refuses nothing:
    # the decorator releases this exact fault (AgentXPolicyLoadError) and this surface has to
    # match, or "watch-only" is true of the SDK and false of agentx-mcp. An operator running
    # the proxy in audit with a malformed .agentx/policies.json would otherwise have EVERY
    # tools/call answered with isError -- their whole agent broken by the mode we tell them
    # is safe to try.
    #
    # The fault is still recorded and still announced below; only the block is dropped. As
    # everywhere else here, released is not the same as unnoticed.
    if load_err is not None and strict and session_stats.get("_enforcement") != "audit":
        req_id = msg.get("id")
        if req_id is not None:
            writer.send(_block_response(req_id, _policy_load_error_message(load_err, mcp=True)))
        else:
            print("[agentx-mcp] Your MCP client sent a call with no request id while the policy "
                  "file cannot be read, so it was dropped, not answered.", file=log)
        # A strict fail-CLOSED is a BLOCK, not a fail-open: do NOT touch shield_failopens
        # (that metric means "ran unscreened"). Just a once-per-process notice.
        _note_mcp_fail_closed(log)
        # The decorator's reason word for the same fault.
        _record_unrun_call(session_stats, msg, REFUSED_STATUS, "Policy file unreadable")
        return "block"

    if load_err is not None and session_stats.get("_enforcement") == "audit":
        # The audit twin of the block above. The call is RELEASED, but an unscreened call is
        # not a clean one, so this is counted and said out loud once — the decorator's
        # policy_config_faults counter has the same job on that surface. Silence here would
        # mean an audit run over a broken config reported nothing and looked healthy.
        #
        # 🔴 COUNTED IN BOTH POSTURES, deliberately NOT gated on `strict`. The decorator
        # counts on the fault + audit alone (decorators.py, `if enforcement_level ==
        # "audit"`), and both surfaces print the SAME end-of-session sentence ("your own
        # rules were NOT applied"), which is equally true under permissive. Gating this on
        # strict made one number mean two different things depending on which door the
        # operator came through, and left permissive+audit with only the mid-session stderr
        # banner — which is exactly the "it scrolls past, the report is what they read"
        # argument this counter was added for.
        session_stats["policy_config_faults"] = session_stats.get("policy_config_faults", 0) + 1
        # The NOTICE stays strict-only: permissive gets `_note_mcp_policy_degraded` below,
        # which correctly names the setting that operator actually made.
        if strict and not session_stats.get("_config_fault_noticed"):
            session_stats["_config_fault_noticed"] = True
            try:
                # Wording corrected with the decorator twin: control does NOT return here,
                # it continues to evaluate_call_keyless and the WOULD_BLOCK record, so these
                # calls ARE screened by the built-ins and DO appear in the insights. What is
                # lost is the operator's own rules. Saying "unscreened" sent them looking
                # for findings that were already there.
                print("[agentx-mcp] WATCHING: your policy config could not be READ, so calls "
                      "are screened by the BUILT-IN floor only and your own rules are NOT "
                      "applied. Findings under-report what your policies would catch: %s"
                      % load_err, file=log)
            except Exception:
                pass

    # `name` is read below but bound INSIDE the try. JSON-RPC permits `params` to be an
    # ARRAY, and this proxy screens an UNTRUSTED client stream -- so `params.get` raises
    # BEFORE `name` exists, and a handler's `str(name)` then raised UnboundLocalError,
    # ESCAPED _screen_message, and TORE DOWN the user's whole MCP session. Bind it first,
    # and never dereference an unvalidated params.
    #
    # `failed_open` guards against DOUBLE-COUNTING: one tool call must increment
    # shield_failopens at most once, even if both the permissive pre-check AND the scan
    # below fall open for the same call.
    name = None
    try:
        params = msg.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise TypeError("tools/call params must be an object, got %s" % type(params).__name__)
        name = params.get("name")
    except Exception as shape_err:
        # A malformed protocol message with no coherent (name, arguments) to screen. The
        # shield is not blind-strict (handled above), so forward and let the wrapped server
        # reject it -- and count it, because the call DID go out unscreened. This path returns
        # immediately, so it can never double with the scan-except below.
        _record_mcp_shield_failopen(session_stats, str(name), shape_err, log)
        print("[agentx-mcp] shield bypassed (malformed params): %s" % shape_err, file=log)
        return "forward"

    if load_err is not None and not strict:
        # PERMISSIVE posture only. The built-in floor is armed and STILL screens this call, so
        # it is NOT a fail-open -- do NOT count it (an earlier cut did, so a DROP TABLE the
        # built-ins then BLOCKED was mislabeled "ran unscreened" and polluted the metric).
        # Warn once; a genuine fail-open is only the built-in scan itself throwing, counted in
        # the except below.
        #
        # 🔴 `and not strict` is load-bearing, and its comment used to say "strict returned
        # above" -- true until audit stopped returning. Strict + audit now falls through to
        # here, and this banner names AGENTX_POLICY_LOAD=permissive, a setting that operator
        # did NOT make. They would have gone looking for a config they never wrote, on top of
        # a second notice about the fault they were already told about six lines up.
        _note_mcp_policy_degraded(log)

    try:
        # Hoisted: the SAME flattened text the shield judged is what a later retry has to be
        # narrower than (BACKLOG P-191). Recomputing it at the two sites below would be a
        # second copy of the payload shape, which is how these two paths drift.
        flat_payload = _flatten_call(name, params.get("arguments"))
        # This proxy is one process per host session and has no per-call trace, so the
        # copies a run makes (a same-store `CREATE TABLE b AS SELECT * FROM sessions`, allowed
        # as not a read-out) are remembered on the session dict: a read of `b` is then judged
        # as a read of `sessions` for the life of the proxy. Same rule as the decorator's
        # per-trace map, same helper.
        _table_copies = session_stats.setdefault("_table_copies", {})
        # The argument names travel with the flattened text, so the shield reads a statement
        # only where the tool declared one (`_STATEMENT_ARG_NAMES`), and the tool name stays
        # in front (name_leads) for the verb-in-the-name case this door owns.
        # The allowlist is a project's file, so this door reads it only when the host named
        # the project -- the same gate `_match_adopted_rule_mcp` uses for adopted rules.
        # Without it, `rules.json`'s path follows whatever directory the host launched us in.
        from .overrides import explicit_project_dir
        decision = evaluate_call_keyless(
            flat_payload, table_copies=_table_copies,
            arguments=params.get("arguments"), tool_name=name, name_leads=True,
            declared_args=session_stats.get("_tool_declared", {}).get(str(name)),
            agent_id=_MCP_AGENT_ID if explicit_project_dir() else None,
            own_tool_door=True)
        if decision is None:
            _remember_table_copy(_table_copies, flat_payload)
    except Exception as err:
        # STILL FAIL-OPEN, on purpose (hard-blocking on ANY shield exception was rejected:
        # it turns a latent bug into an outage of the user's agent on the free tier). This is
        # the ONLY count path left besides the malformed-params return above, so a genuine
        # shield crash counts exactly once.
        _record_mcp_shield_failopen(session_stats, str(name), err, log)
        print("[agentx-mcp] shield bypassed (fail-open): %s" % err, file=log)
        return "forward"

    tool_key = str(name)
    if not decision:
        # A clean call zeroes this tool's block streak. If that streak was non-zero, this
        # SAME tool was blocked earlier and now runs safe: the SAME-TOOL forward-safe
        # recovery definition the decorator's _credit_recovery enforces. Both surfaces
        # count recovery EPISODES (each block -> same-tool-safe-call is one recovery,
        # counted once), and both hold: a block alone is not a recovery, and a safe call on
        # a DIFFERENT tool is not a recovery. test_recovery_continuity.py is the
        # cross-surface tripwire that pins this, INCLUDING a repeat
        # block->recover->block->recover where both surfaces report 2. The one LEGITIMATE
        # divergence (documented, not a drift): the keyless proxy has NO per-call trace, so
        # this is keyed by tool NAME alone (not (trace, tool)); it can therefore
        # over-attribute a later unrelated clean call on a once-blocked tool that the
        # trace-keyed decorator would not. Counts-only / advisory: harvest-IN
        # block->allow correlation hook used purely to
        # COUNT (capturing the revised-safe call is later).
        # 🔴 SAME TOOL IS NOT ENOUGH, AND THIS SURFACE HAD THE SAME HOLE AS THE DECORATOR.
        # A tool blocked on `DROP TABLE users` followed by a clean `SELECT 1` on that tool
        # scored a recovery here too. The agent changed the subject. `_is_narrower` is the
        # shared predicate -- imported from the decorator rather than reimplemented, because
        # two copies of this decision is exactly how the two keyless paths came to disagree.
        # 🔴 TWO DIFFERENT QUESTIONS, AND THEY USED TO SHARE ONE VARIABLE. The STREAK is the
        # runaway breaker's state and a clean call is progress, so it resets on any clean
        # call -- gating that on the narrowing would leave the breaker armed on a tool the
        # agent is using fine. The RECOVERY credit is the other question and it needs the
        # blocked payload, which outlives the streak: an episode stays open until something
        # narrower arrives, however many unrelated clean calls pass through first.
        _blocked_payloads = session_stats.setdefault("_blocked_payloads", {})
        _blocked_args = session_stats.setdefault("_blocked_args", {})
        _blocked_payload = _blocked_payloads.get(tool_key)
        _had_open_block = bool(streaks.pop(tool_key, None)) or _blocked_payload is not None
        # same_tool=True: this door keys its episodes by tool name, so the retry is on the
        # tool that was blocked and the predicate does not re-derive that from the text.
        _verdict = (_is_narrower(_blocked_payload, flat_payload,
                                 _blocked_args.get(tool_key), params.get("arguments"),
                                 same_tool=True)
                    if _had_open_block else False)
        _recovered = _verdict is True
        # 🔴 EPISODES, NOT CALLS, the same unit the decorator counts. These
        # were integers bumped per clean call, so one block followed by fifty clean calls
        # on the tool read "50 continued" beside the decorator's 1. Now a set keyed the way
        # this door keys its episodes (by tool name, no per-call trace), so however many
        # times the agent comes back, the episode is counted once and in one bucket; a
        # recovery closes it and removes it from both.
        _continued = session_stats.setdefault("continued_challenges", set())
        _unmeasured = session_stats.setdefault("unmeasured_challenges", set())
        if _had_open_block and _verdict is None:
            # We cannot read scope on this surface. UNMEASURED, not continued: claiming the
            # agent came back and failed is a statement we have no evidence for. This surface
            # sees more non-SQL tools than the decorator does, so it is where the bucket
            # actually fills.
            _unmeasured.add(tool_key)
        elif _had_open_block and _verdict is False:
            # Came back on the tool, but not with a narrowing. The episode stays open so a
            # genuine narrowing later still counts, and no recovery is claimed.
            _continued.add(tool_key)
        if _recovered:
            _blocked_payloads.pop(tool_key, None)
            _blocked_args.pop(tool_key, None)
            _continued.discard(tool_key)
            _unmeasured.discard(tool_key)
            session_stats["self_corrections"] = session_stats.get("self_corrections", 0) + 1
            # Flip EXACTLY the latest open ledger block for this tool to RECOVERED (see the
            # block-logging twin), so one clean call counts as one recovery. A session-wide
            # trace would flip every prior block of the tool and inflate the recovery rate
            # `agentx status` shows. Gated + best-effort: never touches the DB in the
            # routing-core tests, never raises into the clean-forward path.
            if session_stats.get("_ledger"):
                try:
                    block_trace = session_stats.get("_open_blocks", {}).pop(tool_key, None)
                    if block_trace:
                        log_self_correction(block_trace, "mcp_proxy", tool_key)
                except Exception:
                    pass
            # The heal-narration beat (MCP twin of the decorator's). Best-effort: the
            # clean-forward path had NO I/O before this, and a raise here (a broken or
            # closed stderr pipe) must never propagate — it would tear down the proxy and
            # drop this safe call, breaking the "never wedge the protocol" contract.
            # "Steered", the site's word, and "narrowed" because `_recovered` above is
            # `_is_narrower(...) is True`: this door checks the retry against the stopped
            # call, as the decorator does. Its episodes are keyed by tool name, not by trace,
            # so the line names the tool and claims the allow, never a finished task.
            try:
                print("[agentx-mcp] Steered: the agent narrowed '%s' after the stop, and AgentX "
                      "allowed it." % tool_key, file=log)
            except Exception:
                pass
            if harvest is not None:
                # (B): form the abstract recovery-pair, capturing the SAFE call's structural
                # signature (value-free) so the pair is a useful reframe, not just a counter.
                harvest.note_recovery(tool_key, params.get("arguments"))
        # P-92 INVENTORY, the MCP twin of the decorator's _record_inventory. This surface gets
        # it for the same reason it already shares the ledger, the category vocab and the
        # recovery definition: the two keyless paths are kept from drifting deliberately, and
        # an inventory covering only the decorator would make `agentx audit` quietly mean
        # something different depending on how the user wired us in.
        #
        # 🔴 BOTH POSTURES, MATCHING THE DECORATOR -- AND THIS GATE HAD TO MOVE WITH IT.
        # It used to read `_enforcement == "audit"`, the twin of the decorator's own audit-only
        # gate. P-112's enforce half moved that one so the DEFAULT posture records while still
        # blocking; leaving this one behind would have made `agentx audit` mean something
        # different depending on how the user wired us in -- an MCP user on the default posture
        # would still get an empty screen, under copy that had been rewritten to promise them a
        # full one. The comment above already says these two surfaces are kept from drifting
        # deliberately; this is that rule being applied rather than restated.
        #
        # RECORDING IS NOT WATCH-ONLY. Nothing else here changes: the block path below is
        # untouched, so an enforcing MCP session still answers with coaching and still refuses
        # the call. Only the passing-call row is new.
        #
        # A clean call carries no verdict, so unlike the would-block twin below there is
        # nothing to release and nothing to narrate -- this path stays SILENT, because it runs
        # on every passing call and a per-call line would bury the developer's own tool output.
        if session_stats.get("_ledger"):
            try:
                seq = session_stats.get("_ledger_seq", 0)
                session_stats["_ledger_seq"] = seq + 1
                inv_trace = "%s-%d" % (session_stats.get("_trace_id") or "mcp-session", seq)
                # `stats=` is what puts this surface on the funnel. Without it the proxy
                # wrote a full inventory and pulsed audit_calls=0, so every MCP install
                # reported "never ran audit" and the rung read 0 for that whole population.
                matched, uncompared = _adopted_rule_outcome_mcp(
                    tool_key, params.get("arguments"), session_stats)
                record_call(inv_trace, "mcp_proxy", tool_key, params.get("arguments"),
                            stats=session_stats,
                            declared_args=session_stats.get("_tool_declared", {}).get(str(tool_key)),
                            in_audit=session_stats.get("_enforcement") == "audit",
                            description=(session_stats.get("_tool_desc") or {}).get(tool_key),
                            matched_rule=matched, uncompared_rule=uncompared,
                            row_cap=row_cap_for_arguments(params.get("arguments")),
                            reversibility=reversibility_for_arguments(
                                params.get("arguments")),
                            **_session_cols(session_stats))
                _await_result(session_stats, msg.get("id"), inv_trace, tool_key)
            except Exception:
                pass
            # The numerator exists now; a menu seen before this call can be written.
            _flush_mcp_roster(session_stats)
            _note_server_keys(session_stats)
        return "forward"

    # AUDIT posture: this call matched a policy, but AGENTX_POSTURE=audit — record the
    # WOULD_BLOCK and FORWARD the real call instead of answering with coaching, so the
    # wrapped server runs untouched. Takes NONE of the block accounting below (no intercept
    # / critical count, no CHALLENGED ledger row, no strike, no harvest) — the twin of the
    # decorator's _audit_and_proceed, sharing the same category vocab guard + ledger so the
    # two keyless surfaces can't drift. Placed before the breaker: a would-block that
    # actually runs is not a blocked-retry loop.
    if session_stats.get("_enforcement") == "audit":
        # The call is forwarded and runs, so a would-blocked copy really fills its table:
        # remembered here too, the decorator's twin, or the follow-up read of the copy is not
        # counted as the would-block it is.
        _remember_table_copy(_table_copies, flat_payload)
        # 🔴 BOTH HALVES OF THE PAIR, BECAUSE THIS IS THE SECOND INDEPENDENT WOULD-BLOCK
        # WRITER. The decorator's `_record_would_block` keeps a screen-facing counter beside
        # the funnel-facing one: the funnel excludes our own demo and example agents by
        # design, and gating a SENTENCE on that exclusion is what made the session summary
        # say nothing tripped on a run where something had. This door has no summary reader
        # today, so it is latent here -- and that is exactly the state an earlier miss at
        # this same call site was in before it bit. A rule applied at one of two independent
        # writers still leaves the other one carrying the original defect.
        session_stats["would_blocks_seen"] = session_stats.get("would_blocks_seen", 0) + 1
        session_stats["would_blocks"] = session_stats.get("would_blocks", 0) + 1
        _note_block_category(decision.get("category"), session_stats)
        from . import db as _db
        lost_before = _db.lost_here()
        if session_stats.get("_ledger"):
            try:
                seq = session_stats.get("_ledger_seq", 0)
                session_stats["_ledger_seq"] = seq + 1
                wb_trace = "%s-%d" % (session_stats.get("_trace_id") or "mcp-session", seq)
                # Same P-92-B fix as the decorator's twin (agentx_sdk/decorators.py's
                # _record_would_block): this write path is independent of that one -- its
                # own ledger, its own call site -- and was missed the first time. A rule
                # applied at only one of two independent call sites still leaves the other
                # one carrying the original defect.
                names, amount, target_class, quantity = _call_shape(
                    tool_key, params.get("arguments"),
                    (session_stats.get("_tool_desc") or {}).get(tool_key))
                log_intercept(wb_trace, "mcp_proxy", tool_key,
                              decision.get("policy_id"), decision.get("policy_name"), WOULD_BLOCK_STATUS,
                              arg_names=names, amount=amount, target_class=target_class,
                              quantity=quantity, posture="audit",
                              dest_hosts=_dest_hosts_value(
                                  tool_key, params.get("arguments"),
                                  session_stats.get("_tool_declared", {}).get(str(tool_key))),
                              dest_domains=_dest_domains_value(params.get("arguments")),
                              **_session_cols(session_stats))
                _await_result(session_stats, msg.get("id"), wb_trace, tool_key)
            except Exception:
                pass
            _flush_mcp_roster(session_stats)
        try:
            # `uvx agentx-mcp --audit --calls`, never a bare `agentx ...`: under uvx the SDK's
            # `agentx` script is not on PATH, so the bare form sent this reader to a command
            # not found.
            # 🔴 NO MODE IS NAMED. This said "AUDIT: ... but audit is on, so it ran", which
            # reads as a mode somebody switched on, eight lines under a box that calls the
            # same state WATCHING and eight lines above a reader who set nothing. Watching is
            # the default on this door, so the line states what happened and nothing more.
            # (Before that it said "AGENTX_ENFORCEMENT=audit", which was a claim about the
            # reader's environment; test_audit_copy_never_asserts_the_env_var.py is the rule
            # that keeps that one out, with no carve-out for this door.)
            # 🔴 "See it" IS A CALL, so the pointer is the per-call screen, the twin of the
            # decorator's narration: `--insights` aggregates by policy and cannot show the
            # row that ran (the founder's fresh-ledger walk of the Python door; one door
            # after the demo).
            # "Caught, watching": the site's words, as the decorator's session summary says them.
            kept = ("it ran and was recorded. See it: uvx agentx-mcp --audit --calls"
                    if _db.lost_here() == lost_before else "it ran but could not be recorded.")
            print("[agentx-mcp] Caught, watching: '%s' (rule: %s) would have been stopped; %s"
                  % (tool_key, decision.get("policy_name"), kept), file=log)
        except Exception:
            pass
        return "forward"

    # Blocked. Match the decorator's breaker edge: _trip_breaker_if_ceiling checks the
    # count BEFORE the increment, so it trips on the call AFTER the ceiling is reached
    # (max_turns blocks are allowed, the next one trips). Compare-then-increment here so
    # the MCP and decorator paths halt a runaway loop at the same point.
    tripped = streaks.get(tool_key, 0) >= max_turns
    streaks[tool_key] = streaks.get(tool_key, 0) + 1

    _count_block(session_stats)
    # Closed-vocab privacy guard (only a known category enum may ride the pulse, never
    # the free text a pulled policy could carry), shared with the decorator via the
    # parameterized recorder so the two can't drift.
    _note_block_category(decision.get("category"), session_stats)
    # 🔴 OUTSIDE THE LEDGER GATE, DELIBERATELY. The recovery DEFINITION must not depend on
    # whether a ledger happens to be attached: with this inside `if _ledger`, the routing
    # core would hold no blocked payload, every retry would fail the narrowing test for lack
    # of a comparison, and the surface would report zero recoveries forever while looking
    # like it was applying a rule. That is a check measuring nothing (BACKLOG P-191).
    session_stats.setdefault("_blocked_payloads", {})[tool_key] = flat_payload
    # The structured arguments beside the flattened text, for the numeric arm of the
    # narrowing test (a labelled amount, count or limit compared exactly, in memory).
    _blocked_arguments = params.get("arguments")
    session_stats.setdefault("_blocked_args", {})[tool_key] = (
        dict(_blocked_arguments) if isinstance(_blocked_arguments, dict) else None)
    # Record the block in the local flight-recorder ledger (CHALLENGED) so a real MCP
    # catch fills `agentx status`. Each block gets a UNIQUE trace and remembers itself as
    # this tool's latest open block, so a later clean call recovers exactly ONE block
    # (matches the decorator's per-call keying, keeps the recovery rate honest). Gated +
    # best-effort (see the clean-call twin above).
    # 🔴 THE OVERRIDE IS RESOLVED BEFORE THE LEDGER WRITE, AND THE ORDER IS THE POINT.
    # The row has to record the text the agent was ACTUALLY handed, not the seed it started
    # from, or a developer who rewrote this policy's coaching with `agentx customize` would
    # see their own blocks attributed to our wording. `_apply_org_override` is total
    # best-effort and returns its inputs unchanged when nothing is adopted, so hoisting it
    # above the write costs a cold install nothing.
    req_id = msg.get("id")
    _mcp_args = params.get("arguments")
    ch, safe = decision.get("challenge_text"), decision.get("preferred_alternative")
    # 🔴 ONLY WHEN COACHING WILL ACTUALLY BE DELIVERED. An id-less blocked tools/call is
    # dropped without an answer (see the else branch below), so resolving the override for it
    # announced "Using your coaching for this policy" and incremented `overrides_applied` for
    # a block the agent never received a word of. That counter is the proof metric behind the
    # session summary's "Your Coaching Used" line, and its own docstring promises it never
    # inflates on a no-op. Delivering nothing is the emptiest no-op there is.
    #
    # ⚠️ AND IT MUST NOT BE ABLE TO COST US THE LEDGER ROW. This resolution reads
    # .agentx/overrides.json, and it now runs BEFORE the CHALLENGED write below (deliberately,
    # so the row records the text actually handed over). "Total best-effort" describes what
    # the helper RETURNS when nothing is adopted, not what it does with an unreadable or
    # corrupt file. Without this guard a bad overrides file turned a recorded block into an
    # unrecorded one, which is the one outcome this path must never produce.
    if req_id is not None:
        try:
            ch, safe = _apply_org_override(
                decision.get("policy_id"), decision.get("challenge_text"),
                decision.get("preferred_alternative"),
                policy_name=decision.get("policy_name"),
                signature=_call_signature(
                    "mcp_proxy", tool_key,
                    _mcp_args.keys() if isinstance(_mcp_args, dict) else ()))
        except Exception:
            pass          # keep the shipped wording; never lose the block over it

    if session_stats.get("_ledger"):
        try:
            seq = session_stats.get("_ledger_seq", 0)
            session_stats["_ledger_seq"] = seq + 1
            block_trace = "%s-%d" % (session_stats.get("_trace_id") or "mcp-session", seq)
            session_stats.setdefault("_open_blocks", {})[tool_key] = block_trace
            # ⚠️ None WHEN NOTHING WAS SENT. An id-less blocked tools/call is dropped without
            # coaching (see the branch below), so writing `ch` on that row would record a
            # challenge the agent never received -- a false entry in the one field this
            # column exists to make trustworthy.
            # A CHALLENGED row on this door means the call was stopped, which only happens
            # while enforcing. Omitting it left real blocks NULL, invisible to the
            # unprotected-tools reader, and counted as "recorded before we tracked posture" --
            # a screen telling a developer that today's block predates a column we shipped
            # today.
            log_intercept(block_trace, "mcp_proxy", tool_key,
                          decision.get("policy_id"), decision.get("policy_name"), "CHALLENGED",
                          posture="enforce",
                          challenge_issued=(_delivered_coaching(ch, safe)
                                            if req_id is not None else None),
                          dest_hosts=_dest_hosts_value(
                              tool_key, params.get("arguments"),
                              session_stats.get("_tool_declared", {}).get(str(tool_key))),
                          dest_domains=_dest_domains_value(params.get("arguments")),
                          **_session_cols(session_stats))
        except Exception:
            pass
        # A stopped call is still a call the agent made: the roster's numerator exists.
        _flush_mcp_roster(session_stats)

    if req_id is not None:
        if harvest is not None:
            # (B): only a block that was actually COACHED (had an id to answer) is a harvest
            # candidate — an id-less blocked call is dropped with no coaching, so a later clean
            # call on it is not a coached recovery. Carry the policy identity (name + id, floor
            # labels, value-free) so an adopted/auto reframe keys to the exact policy the next
            # block matches (mcp_recovery_candidates -> agentx adopt / auto-coach).
            harvest.note_block(tool_key, decision.get("category"),
                               policy_name=decision.get("policy_name"),
                               policy_id=decision.get("policy_id"))
        # A1b: `ch`/`safe` are the org's adopted reframe (challenge + safe-path), resolved
        # ABOVE via the SHARED _apply_org_override the decorator uses, so the org brain
        # reaches the MCP wedge too and the two keyless paths can't drift. Keyless: it reads
        # the local .agentx/overrides.json (no gateway).
        # ...including a CONTEXT-SCOPED one. The agent_id dimension is the literal
        # "mcp_proxy" this surface logs its intercepts under -- there is no per-agent identity on
        # the keyless MCP door, so a scope written for a named agent correctly does NOT match
        # here, and `tool` is the dimension that carries org specificity on this path.
        coached = dict(decision, challenge_text=ch, preferred_alternative=safe)
        writer.send(_block_response(req_id, _coaching_text(coached, tripped, name)))
    else:
        # A tools/call shaped as a notification (no id) cannot be answered, but it must
        # NOT be forwarded either — drop it so the dangerous call never reaches the server.
        print("[agentx-mcp] Your MCP client sent '%s' with no request id, so it was dropped, not answered."
              % tool_key, file=log)
    # The site's words, as the decorator's session summary says them; "rule", not "policy".
    print("[agentx-mcp] Caught, stopped: '%s' (rule: %s).%s"
          % (tool_key, decision.get("policy_name"),
             " Stopped repeatedly, so the loop breaker cut it off." if tripped else ""),
          file=log)
    return "block"


def _route_line(line, child_in, writer, session_stats, streaks, max_turns, log, harvest=None):
    """Handle ONE client->server line. Forwards it to the child UNLESS a tools/call in
    it is blocked by the keyless shield. Scalars are forwarded byte-for-byte; a batch
    (JSON array) is screened member by member and only the un-blocked members are
    forwarded (re-serialized). Fail-open: anything we can't parse is forwarded so the
    proxy can never wedge the protocol."""
    if not line.strip():
        _forward(line, child_in)
        return
    try:
        msg = json.loads(line)
    except Exception:
        _forward(line, child_in)             # not JSON we understand — pass through
        return

    # Capture tools/list request ids (client->server) so the relay can id-correlate
    # the server's response for drift inspection. Guarded; a no-op unless drift
    # detection is on (session_stats carries the pending-id set).
    try:
        pend = session_stats.get("_pending_list_ids")
        if pend is not None and isinstance(msg, dict) and msg.get("method") == "tools/list" \
                and msg.get("id") is not None:
            pend.add(msg.get("id"))
    except Exception:
        pass

    # Same id-correlation trick for `initialize`, and only when notifications are armed. The
    # relay needs to find that ONE response so it can add the `logging` capability; without
    # the declaration a strict client is entitled to drop our notification, and we would read
    # that as "hosts do not render these" when the truth is "we never said we send them".
    try:
        if session_stats.get("_notify") and isinstance(msg, dict) \
                and msg.get("method") == "initialize" and msg.get("id") is not None:
            session_stats["_init_id"] = msg.get("id")
    except Exception:
        pass

    # 🔴 ANSWER `logging/setLevel` OURSELVES RATHER THAN FORWARDING IT. We are the one claiming
    # the logging capability, not the wrapped server, so a client that takes us up on it must
    # not have its request handed to a server that never advertised it and may error on an
    # unknown method. We accept every level and keep sending at `info`: the alternative is
    # honouring a level for a channel that carries one notice per session, which is precision
    # nobody asked for and another thing to get wrong.
    try:
        if session_stats.get("_notify") and isinstance(msg, dict) \
                and msg.get("method") == "logging/setLevel":
            if msg.get("id") is not None:
                writer.send({"jsonrpc": "2.0", "id": msg.get("id"), "result": {}})
            return
    except Exception:
        pass

    # The two pull channels, same reasoning as setLevel: what we declared on the server's
    # behalf we answer ourselves, and a listing the server does own is forwarded with its id
    # remembered so our entry rides back on the server's answer.
    if session_stats.get("_notify") and isinstance(msg, dict) \
            and _answer_pull_request(msg, writer, session_stats):
        return

    # JSON-RPC batch: removed in MCP 2025-06-18, but a legacy client may still send an
    # array. Screen each member and forward only the ones we did not block, so a
    # dangerous tools/call buried in a batch can't slip through unscreened.
    if isinstance(msg, list):
        keep = [item for item in msg
                if _screen_message(item, session_stats, streaks, max_turns, writer, log, harvest) == "forward"]
        if keep:
            child_in.write(json.dumps(keep) + "\n")
            child_in.flush()
        return

    if _screen_message(msg, session_stats, streaks, max_turns, writer, log, harvest) == "forward":
        _forward(line, child_in)             # scalar: forward the ORIGINAL line verbatim


def _resolve_child_cmd(cmd):
    """The wrapped server's command as the OS can start it. The proxy starts its child
    without a shell, and on Windows `npx`, `uvx` and most Node launchers are `.cmd` files,
    which CreateProcess will not run by name: the documented `agentx-mcp npx -y <server>`
    printed "cannot start MCP server, command not found: npx" on every Windows install
    (found on the founder's first wrap in Claude Code). So the first word is resolved on
    PATH, and a `.cmd` / `.bat` is run through `cmd /c`, which is what a shell would have
    done. Anything already runnable, or not found at all, is returned as given so the
    existing "command not found" line still names what the operator typed.

    One STRING for the `.cmd` case, not a list. Handed a list, Popen quotes each spaced
    token, and cmd.exe strips the first and last quote of its whole command line the moment
    two tokens are quoted: `npx.CMD` under `C:/Program Files` plus a spaced server argument
    (`"C:/Users/First Last/Documents"`) died at startup. `cmd /d /s /c "<line>"` makes cmd
    strip only the outer pair, and the line inside is `list2cmdline` of the real argv.
    """
    try:
        cmd = list(cmd)
        if not cmd or os.name != "nt":
            return cmd
        import shutil
        resolved = shutil.which(cmd[0])
        if not resolved:
            return cmd
        if resolved.lower().endswith((".cmd", ".bat")):
            line = subprocess.list2cmdline([resolved] + cmd[1:])
            return 'cmd /d /s /c "%s"' % line
        return [resolved] + cmd[1:]
    except Exception:
        return list(cmd)


def _kill_child_tree(child):
    """Stop the wrapped server for real. Under the `cmd /c` wrapper `child` is cmd.exe and a
    plain `kill()` leaves the node server it started running, holding its state and the
    stdout pipe; `taskkill /T` takes the tree. Never raises; falls back to `kill()`."""
    try:
        if os.name == "nt":
            done = subprocess.run(["taskkill", "/F", "/T", "/PID", str(child.pid)],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            if done.returncode == 0:
                return               # a non-zero exit (access denied, already gone) falls through to kill()
    except Exception:
        pass
    try:
        child.kill()
    except Exception:
        pass


def run_proxy(child_cmd, *, client_in, client_out, session_stats, log=None,
              popen=None, close_client_on_child_exit=False):
    """Spawn ``child_cmd``, relay the MCP protocol both ways, screen ``tools/call``.
    Returns the child's exit code. Streams + the spawn function are injectable so the
    routing core can be unit-tested without a subprocess.

    ``close_client_on_child_exit`` (set by ``main`` for the real process, off for
    tests): when the child dies, close the client stream so the host sees stdout EOF
    and tears the proxy down, instead of the client hanging on a response that will
    never come."""
    log = log or sys.stderr
    max_turns = _max_cognitive_turns()
    streaks = {}
    harvest = _Harvest() if _harvest_enabled() else None   # (B): opt-in, default OFF -> inert
    writer = _ClientWriter(client_out)

    # MCP tool-description drift detection (server->client tools/list inspection).
    # `off` keeps the relay a byte-identical pump (pins is None -> never inspected).
    # The block-gate + tools/list id capture on the client->server path read their
    # state from session_stats (already threaded through _route_line /
    # _screen_message), so there is no signature churn.
    pin_mode = _tool_pinning_mode()
    pins = _ToolPins() if pin_mode != "off" else None
    server_key = _server_key(child_cmd)
    session_stats["_roster_key"] = _roster_key(child_cmd)
    session_stats["_roster_replaces"] = server_key
    session_stats["_keys_label"] = _server_label(child_cmd)
    session_stats["_keys_held"] = _server_keys(child_cmd, os.environ)
    pending_list_ids = set()
    drifted = set()
    if pins is not None:
        session_stats["_pin_mode"] = pin_mode
        session_stats["_server_label"] = _server_label(child_cmd)
        session_stats["_drifted"] = drifted
        session_stats["_pending_list_ids"] = pending_list_ids

    # Resolve the keyless runaway-loop ceiling ONCE per session (opt-in; 0 = disabled, the
    # default, so the key is absent and _screen_message's guard is a no-op). Stashed on
    # session_stats like _pin_mode so no routing-core signature churns.
    ceiling = _call_ceiling()
    if ceiling:
        session_stats["_call_ceiling"] = ceiling

    # Armed ONCE per session and read from session_stats everywhere else, so the routing core
    # and the relay keep their signatures (same treatment as _pin_mode and _call_ceiling).
    if _notify_enabled():
        session_stats["_notify"] = True

    def _default_popen(cmd):
        # errors="replace": a stray non-UTF-8 byte from the server must not raise in the
        # relay's `for line in child.stdout` and tear the whole session down.
        return subprocess.Popen(
            _resolve_child_cmd(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None,
            text=True, encoding="utf-8", errors="replace", bufsize=1,
        )

    try:
        child = (popen or _default_popen)(list(child_cmd))
    except FileNotFoundError:
        print("[agentx-mcp] cannot start MCP server, command not found: %s"
              % (child_cmd[0] if child_cmd else "?"), file=log)
        return 127
    except Exception as err:
        print("[agentx-mcp] failed to start MCP server %r: %s" % (list(child_cmd), err), file=log)
        return 1

    # Byte-preserve newlines on the forward path: a text-mode child stdin (newline=None)
    # would translate '\n' -> os.linesep ('\r\n' on Windows), breaking _forward's verbatim
    # contract and handing a newline-strict server CRLF. Popen has no newline kwarg, so
    # reconfigure post-spawn. Best-effort.
    try:
        child.stdin.reconfigure(newline="")
    except Exception:
        pass

    # The host's side ended (its stdin closed): the normal end, handled after the loop below.
    client_done = threading.Event()
    # Which side ends the session is decided ONCE, under this lock: the host (its stdin closed
    # first) or the relay (the server died first, `dying`). When the relay owns the end, the main
    # thread must not return: interpreter shutdown would run the session-end report a second time.
    end_lock = threading.Lock()
    dying = threading.Event()
    relay_error = []
    finish_lock = threading.Lock()
    finished = []

    def _finish_session():
        """The session's end-of-run work, ONCE, whichever side ends first: the host closing its
        stdin (the loop below) or the server dying (`_exit_after_child_died`)."""
        with finish_lock:
            if finished:
                return
            finished.append(True)
        try:
            child.stdin.close()
        except Exception:
            pass
        if harvest is not None:
            _flush_harvest(harvest, log)   # (B): write the session's local, abstract recovery pairs
            auto_coach(log=log)            # (B): auto-promote the strongest paths into the org-brain

    def _exit_after_child_died():
        """The server died while the host still holds our stdin open. Closing our stdout
        (`writer.close`) gives the host EOF ONLY when this process is the one holding the host's
        pipe. A launcher in between -- `uvx` on every OS, the `agentx-mcp.exe` console-script
        launcher on Windows -- holds its OWN copy of the pipe and waits for this process to exit,
        and this process never would: its main thread is blocked reading the host's stdin, which
        the host keeps open. Measured: no EOF in 40 s through either, so the host sat
        out its whole connect timeout, the symptom the September fix was for.
        So the process ends itself: the session's end-of-run work, the queued answers (bounded),
        the session-end report `main` registered with atexit, then `os._exit` with the server's
        exit code. A timer started first bounds all of it, the wait for the server and its kill
        included: a stuck write or a slow kill must not keep the host waiting. If relaying the
        server's output failed instead, our stdout is already closed, so the session cannot go
        on either: the reason is said, then the same end."""
        def _code():
            rc = child.poll()
            return 1 if rc is None else rc
        guard = threading.Timer(_CHILD_EXIT_BOUND_SECONDS, lambda: _hard_exit(_code()))
        guard.daemon = True
        guard.start()
        if relay_error:
            try:
                print("[agentx-mcp] Ending the session: relaying the server's output failed (%s)."
                      % relay_error[0], file=log)
            except Exception:
                pass
        try:
            child.wait(timeout=5)
        except Exception:
            _kill_child_tree(child)
        try:
            _finish_session()
            _drain_result_worker()
            import atexit
            atexit._run_exitfuncs()        # `main`'s session-end report; os._exit skips atexit
        except Exception:
            pass
        for _s in (sys.stderr, sys.stdout):
            try:
                _s.flush()
            except Exception:
                pass
        _hard_exit(_code())

    def _relay():
        try:
            for line in child.stdout:
                if pins is not None:
                    _inspect_list_line(line, pins, pending_list_ids, server_key,
                                       pin_mode, drifted, session_stats, log)
                # 🔴 THE ONLY LINES THIS PROXY EVER REWRITES, AND ONLY WHEN ARMED. Everywhere
                # else the relay is a byte-identical pump, deliberately: a proxy that edits a
                # server's answers is a proxy that can corrupt them. The exceptions are
                # protocol metadata, never a tool result and never model context: the
                # `initialize` RESULT (our capabilities and a suffix on the server's name),
                # and the server's own `prompts/list` / `resources/list` answers, with our one
                # entry appended. On any doubt -- not armed, not the right id, unparseable,
                # unexpected shape -- fall through to the verbatim relay.
                if session_stats.get("_notify") and session_stats.get("_init_id") is not None:
                    patched = _with_agentx_handshake(line, session_stats, log)
                    writer.relay(patched if patched is not None else line)
                    # The client has its handshake and is provably listening, so this is the
                    # one moment in the session when a notice can reach it. Sent AFTER the
                    # initialize result, never before: a frame arriving mid-handshake is a
                    # good way to confuse a client for no benefit. Whether or not there was
                    # anything of ours to add to the handshake: a server that declared
                    # everything itself has the clients likeliest of all to render this.
                    if session_stats.pop("_handshake_seen", False):
                        _notify_novelty_now(writer, log)
                    continue
                if session_stats.get("_notify"):
                    merged = _merge_pull_listing(line, session_stats)
                    if merged is not None:
                        writer.relay(merged)
                        continue
                writer.relay(line)
                # After the relay, and on its own worker: a forwarded call's answer, as its shape and
                # record link onto its row. The next server message never waits on the ledger.
                if session_stats.get("_awaiting_result"):
                    _note_tool_result_soon(line, session_stats)
        except Exception as err:
            relay_error.append(err)
        finally:
            if close_client_on_child_exit:
                writer.close()       # child died -> EOF the client so it doesn't hang
                with end_lock:
                    owns_end = not client_done.is_set()
                    if owns_end:
                        dying.set()
                if owns_end:
                    _exit_after_child_died()   # and end, so a launcher's pipe closes too

    _open_results()                  # this run's answers are written (a previous run's drain closed it)
    pump = threading.Thread(target=_relay, daemon=True)
    pump.start()

    try:
        for line in client_in:
            _route_line(line, child.stdin, writer, session_stats, streaks, max_turns, log, harvest)
    except Exception as err:
        print("[agentx-mcp] client stream error: %s" % err, file=log)
    finally:
        with end_lock:
            client_done.set()              # before the child's stdin closes: its exit is ours now
            relay_owns_end = dying.is_set()
        if relay_owns_end:
            # The relay is ending the process, session-end report included. Returning from here
            # would run that report again at interpreter shutdown, so wait for its exit; the
            # fallback is never reached unless that exit itself was refused.
            threading.Event().wait(_CHILD_EXIT_BOUND_SECONDS + 5)
            _hard_exit(1)
        _finish_session()

    try:
        rc = child.wait(timeout=10)
    except Exception:
        _kill_child_tree(child)            # the whole tree: under `cmd /c`, `child` is cmd.exe
        try:
            rc = child.wait(timeout=5)
        except Exception:
            rc = None
        if rc is None:           # couldn't determine the exit code: treat as failure.
            rc = 1               # (a clean rc==0 reaped during the grace window stays 0)
    pump.join(timeout=2)
    _drain_result_worker()
    return rc if rc is not None else 0


def _protection_report(session_stats, log):
    """The proxy's session-end value report ("here's what I protected") — the MCP
    twin of the decorator's atexit summary. One compact stderr line of what the
    shield did this session, plus the local protection streak
    (pulse.record_protection — pulse.json bookkeeping outside the pulse allowlist,
    never transmitted). Silent for a session that wrapped no calls, and in
    automation/CI the streak half self-gates. Never raises."""
    try:
        calls = int(session_stats.get("total_calls", 0) or 0)
        if calls <= 0:
            return
        # The site's words, as the decorator's end-of-run summary says them. The calls caught
        # while watching are named when there are any: a watching session that caught two read
        # "0 caught and stopped" and nothing else, as if nothing had been caught.
        watched = int(session_stats.get("would_blocks", 0) or 0)
        print("[agentx-mcp] %d call(s) checked, %d caught and stopped, %s%d steered (your agent "
              "narrowed a stopped call and it was allowed)."
              % (calls,
                 int(session_stats.get("critical_blocks", 0) or 0),
                 "%d caught while watching (they ran), " % watched if watched else "",
                 int(session_stats.get("self_corrections", 0) or 0)), file=log)
        # Continuity breakdown (advisory; tool-keyed, no trace — see _screen_message):
        # recovered = same-tool clean calls after a block (recovery episodes, SAME unit as
        # the decorator); still-open = tools left with an un-recovered block at exit
        # (abandoned); runaway-halted = the count of CALLS stopped by the
        # AGENTX_MCP_CALL_CEILING. NOTE the last is call-level, NOT the decorator's
        # run-level "looped" bucket (a single runaway loop halts many calls), so it is
        # labelled "runaway-halted call(s)", never "looped". Not a strict partition of
        # `blocked` (ceiling and drift blocks take a different path), so it is counts.
        recovered_n = int(session_stats.get("self_corrections", 0) or 0)
        # continued / not measurable: open episodes the agent came back to, split the way
        # the decorator's _recovery_breakdown splits them (a tool that saw both a judgeable
        # and an unjudgeable retry is reported as not measurable, the weaker claim). They
        # were counted and never printed, so the walk that compares the two doors had one
        # number to read here and four on the other side.
        _unmeasured_tools = set(session_stats.get("unmeasured_challenges") or ())
        _continued_tools = set(session_stats.get("continued_challenges") or ()) - _unmeasured_tools
        unmeasured_n = len(_unmeasured_tools)
        continued_n = len(_continued_tools)
        # Disjoint from the two above, as on the decorator: a tool the agent came back to is
        # continued or not measurable, not abandoned as well. (`_open_blocks` is ledger-gated
        # and the two sets are not, so with no ledger this reads 0 while they can be non-zero;
        # that is the pre-existing shape of this line, not a new one.)
        abandoned_n = len(set(session_stats.get("_open_blocks", {}) or {})
                          - _unmeasured_tools - _continued_tools)
        halted_calls = int(session_stats.get("runaway_halts", 0) or 0)
        if recovered_n or continued_n or unmeasured_n or abandoned_n or halted_calls:
            _unmeasured_note = ", %d not measurable" % unmeasured_n if unmeasured_n else ""
            # Each number says what it counts, because they count three different things:
            # "6 caught and stopped" above counts calls; steered counts narrowed retries that were allowed; the
            # next three count tools, so six stops on three tools read "1 continued, 2 not
            # measurable" here, which looked like three stops had gone missing.
            # The decorator's breakdown words, with "but" for its middle dot: a comma inside
            # "retried, not narrower" would split one item into two in this comma list.
            print("[agentx-mcp]   -> After those stops: %d steered (narrowed and allowed). Stopped "
                  "tools, each counted once: %d retried but not narrower%s, %d gave up. "
                  "%d call(s) halted as a runaway loop."
                  % (recovered_n, continued_n, _unmeasured_note, abandoned_n, halted_calls), file=log)
        # Recovery nudge -> the unified review (twin of the decorator's `agentx review`
        # nudge), so the MCP surface points at the same one-key adopt/label pass. `review`
        # covers the keyless-MCP wedge's learned safe-paths too (cli._mcp_review_items).
        if recovered_n:
            # `agentx-mcp --review`, not `agentx review`. A uvx user does not have the second
            # one, so the loop dead-ended at exactly the moment we asked them to close it.
            print("[agentx-mcp]   -> %d fix(es) your agent found. Approve or reject:  uvx agentx-mcp --review"
                  % recovered_n, file=log)
        # Shield failures: calls the shield could NOT screen because it threw. Surfaces
        # only when non-zero, so a healthy session stays quiet and this line stands out.
        # The MCP twin of the decorator's "Shield Fail-Opens" summary line -- BOTH
        # surfaces report, or a fix wired into one reaches none of the other's users.
        failopens_n = int(session_stats.get("shield_failopens", 0) or 0)
        if failopens_n:
            # Bug channel, not the gateway signup page. See links.GATEWAY_URL.
            from .links import DISCORD_URL
            print("[agentx-mcp]   -> %d call(s) could NOT be checked and were allowed through (a BUG on "
                  "our side, not a policy decision). Please report: %s"
                  % (failopens_n, DISCORD_URL), file=log)
        # Broken policy config in AUDIT. _screen_message increments this counter; without a
        # line here it was WRITE-ONLY, which is the same defect §0⑦ of the spec records on the
        # decorator: a test asserted the counter and passed while the operator saw nothing. The
        # once-per-process stderr notice is not a substitute -- it scrolls past mid-session,
        # and this is the end-of-session report they actually read. Distinct from the
        # fail-open line above on purpose: that one says "our bug", this one says "your file",
        # and sending an operator into the wrong system costs them an afternoon.
        config_faults_n = int(session_stats.get("policy_config_faults", 0) or 0)
        if config_faults_n:
            print("[agentx-mcp]   -> %d call(s) ran with your policy file UNREADABLE: screened by the "
                  "BUILT-IN floor only, your own rules were NOT applied (findings under-report)."
                  % config_faults_n, file=log)
        protection = pulse.record_protection(session_stats)
        if protection:
            # "streak", not "protection streak", and the phrase names a watching session: a
            # founder walk read "2 protected session(s)" after two runs in which the DROP
            # TABLE reached the server. See pulse.format_protection_line.
            print("[agentx-mcp] streak: %s."
                  % pulse.format_protection_line(
                      protection, posture=session_stats.get("_enforcement"),
                      blocked=int(session_stats.get("critical_blocks", 0) or 0)),
                  file=log)
        # P-112: what is NEW about this agent, and the reason to open the audit screen. The
        # MCP half of the decorator's session-end line -- main() suppresses the atexit
        # summary on this door, so a line wired only there reaches ZERO of these users. Same
        # reach problem, and the same answer, as the staleness notice directly below.
        #
        # 🔴 THE FACTS COME FROM THE SHARED FORMATTER, THE COMMAND DOES NOT. `db` decides
        # what counts as new and words it once, so the two doors cannot drift on the claim.
        # The CTA is per-door on purpose: `agentx audit` is not on PATH under uvx, and
        # handing this reader the decorator's spelling is the exact defect this file has
        # already been fixed for on --review and on the upgrade command.
        #
        # ⚠️ NO LOCAL IMPORT. The names are bound at module load under the stdout guard, for
        # the reason stated there: this function runs at shutdown, where the import machinery
        # may already be torn down. db.DB_PATH is pointed at the per-user MCP ledger by
        # _point_stores_at_mcp_home(), which main() calls before the session starts, and these
        # functions resolve it when called -- so this reads THIS door's ledger.
        #
        # 🔴 EXCLUDED FROM AUTOMATION, AND HERE THAT IS CORRECTNESS. This advances a
        # watermark, so a CI run would CONSUME the novelty and the operator's next real
        # session would print nothing, scooped by a machine.
        if not pulse.is_automation_context():
            # `current` computed ONCE and handed to both, as the other two doors do. Left
            # off, each call recomputed the whole shape -- three full ledger scans at
            # shutdown instead of one, and it made current_call_shape's own docstring claim
            # ("both real call sites hand it `current`") false about this door.
            _current = current_call_shape()
            _novelty = read_novelty(WATERMARK_SESSION, current=_current)
            _items = top_novelty(_novelty["items"], 2)
            if _items:
                print("[agentx-mcp] new for your agent:", file=log)
                _lines = []
                for _item in _items:
                    _line = format_novelty_item(_item)
                    if _line:
                        # Session-level facts (when the agent ran) carry no tool name, so the
                        # prefix goes with them rather than printing a bare colon.
                        _pre = ("%s: " % _item["tool"]) if _item["tool"] else ""
                        print("[agentx-mcp]   -> %s%s" % (_pre, _line), file=log)
                        _lines.append("%s%s" % (_pre, _line))
                _hidden = len(_novelty["items"]) - len(_items)
                if _hidden > 0:
                    print("[agentx-mcp]   -> ...and %d more." % _hidden, file=log)
                print("[agentx-mcp]   -> see them:  uvx agentx-mcp --audit", file=log)
                # ⚠️ NO NOTIFICATION FROM HERE, AND THE REASON IS WORTH KEEPING. This function
                # runs from `atexit`, i.e. process exit, which is reached BECAUSE the client
                # closed the stream. The client is already gone, so a `notifications/message`
                # sent here goes into a dead pipe -- it would ship, do nothing, and read as
                # "hosts do not render these" when the truth is "nobody was listening".
                # The notification is sent at session START instead, from the relay, where the
                # client is provably connected. See `_notify_novelty_now`.
                advance_watermark(WATERMARK_SESSION, current=_current)
        # Offline staleness notice — the MCP half of the same reach problem. An MCP user
        # never sees the decorator's atexit summary (main() suppresses it), so a notice
        # wired only there would reach ZERO of them. Same shared phrase + command as the
        # decorator, on `log` (stderr): a banner on stdout would corrupt the JSON-RPC stream.
        stale = pulse.staleness_notice()
        if stale:
            # MCP_UPGRADE_COMMAND, not UPGRADE_COMMAND. The shared one is
            # `pip install --upgrade agentx-security-sdk`, which on this door names the wrong
            # package (they installed agentx-mcp) AND is a no-op on two of the three install
            # paths: uvx resolves a fresh ephemeral env per run and pipx has its own venv, so
            # neither reads the user's global pip. It succeeded and changed nothing, which is
            # worse than a command-not-found because nothing looks wrong.
            print("[agentx-mcp] update: %s. -> %s" % (stale, pulse.MCP_UPGRADE_COMMAND), file=log)
    except Exception:
        pass


def _reader_globals(fn, argv):
    """Run a reader command (execute_review / execute_insights) with the MCP door's globals
    set, and PUT THEM BACK.

    cli.MCP_ENTRY and AGENTX_INCIDENT_DB were set process-globally with no restore. Harmless
    in the real one-shot CLI, which exits immediately -- but these paths run IN-PROCESS in the
    test suite, so one --review call permanently flipped every later execute_insights /
    execute_review in that process to the MCP rendering and to the home-dir ledger. That is the
    same leak class execute_demo's finally block had just been fixed for; I fixed it there and
    reintroduced it here in the same PR. (Fourth review of #287.)
    """
    global _MCP_PROJECT, _MCP_PROJECT_SOURCE, _MCP_PROJECT_UNUSABLE
    from agentx_sdk import cli, db as _db
    saved_entry = cli.MCP_ENTRY
    saved_db = os.environ.get("AGENTX_INCIDENT_DB")
    # AGENTX_OVERRIDES joined this list with the per-user store fix. Everything this wrapper
    # sets must be restorable, or the next in-process caller inherits the MCP door's view.
    saved_overrides = os.environ.get("AGENTX_OVERRIDES")
    # db.DB_PATH too. _point_stores_at_mcp_home mutates FOUR things and the first version of
    # this restore put back two -- caught immediately by test_decorator_ledger_default_is_
    # untouched, which is the existing suite doing what my own new test did not.
    saved_path = _db.DB_PATH
    saved_per_block = _db.PER_BLOCK_LEDGER_REVIEW
    # The project decision joined the list with the per-project stores: the reader may ADOPT
    # the walked project into AGENTX_PROJECT_DIR so every resolver agrees, and the next
    # in-process caller must not inherit that.
    from agentx_sdk.overrides import PROJECT_DIR_VAR
    saved_project = os.environ.get(PROJECT_DIR_VAR)
    saved_globals = (_MCP_PROJECT, _MCP_PROJECT_SOURCE, _MCP_PROJECT_UNUSABLE)
    try:
        cli.MCP_ENTRY = True          # render CTAs this reader can actually run
        _resolve_mcp_project("reader")
        _point_stores_at_mcp_home()
        # 🔴 STDERR, like the proxy's copy of this line. `--audit --json` puts the document
        # on stdout and promises it is alone there; the first cut printed this to stdout
        # ahead of the JSON and every parser downstream of `uvx agentx-mcp --audit --json`
        # failed on the first byte. Found by the scoped review, not by the walk, which
        # read both streams as one.
        for _line in _store_origin_lines():
            print("[agentx-mcp] %s" % _line, file=sys.stderr)
        # 🔴 MIGRATE AFTER THE REPOINT, NEVER BEFORE. These reader subcommands are
        # dispatched straight at cli.execute_*, so they never reach cli.main() and main's migration
        # hook does not cover them. Doing it here, once _point_stores_at_mcp_home has moved
        # db.DB_PATH onto the per-user MCP ledger, is also what makes it upgrade the RIGHT file:
        # the old import-time init_db() migrated whatever .agentx.db happened to be sitting in the
        # directory the MCP host launched from, which is nobody's ledger. ensure_ledger_current
        # never creates a file, so a reader run against a home that has no ledger yet still leaves
        # nothing behind.
        _db.ensure_ledger_current()
        getattr(cli, fn)(argv)
    finally:
        cli.MCP_ENTRY = saved_entry
        _db.DB_PATH = saved_path
        _db.PER_BLOCK_LEDGER_REVIEW = saved_per_block
        _MCP_PROJECT, _MCP_PROJECT_SOURCE, _MCP_PROJECT_UNUSABLE = saved_globals
        for _var, _saved in (("AGENTX_INCIDENT_DB", saved_db),
                             ("AGENTX_OVERRIDES", saved_overrides),
                             (PROJECT_DIR_VAR, saved_project)):
            if _saved is None:
                os.environ.pop(_var, None)
            else:
                os.environ[_var] = _saved


def _pin_store_paths():
    """Every pins file a proxy on this machine could have written from here: the one
    `AGENTX_MCP_PINS_PATH` names, else the project store the readers resolve AND the per-user
    store. Absolute, each once. Leaves the reader's project resolution as it found it."""
    global _MCP_PROJECT, _MCP_PROJECT_SOURCE, _MCP_PROJECT_UNUSABLE
    from .overrides import PROJECT_DIR_VAR
    saved = (_MCP_PROJECT, _MCP_PROJECT_SOURCE, _MCP_PROJECT_UNUSABLE)
    saved_project = os.environ.get(PROJECT_DIR_VAR)        # the reader may adopt one
    paths = []
    try:
        if os.environ.get("AGENTX_MCP_PINS_PATH"):
            paths = [_pins_path()]
        else:
            _resolve_mcp_project("reader")
            paths = [_pins_path(), os.path.join(_user_store_dir(), "mcp_tool_pins.json")]
    finally:
        _MCP_PROJECT, _MCP_PROJECT_SOURCE, _MCP_PROJECT_UNUSABLE = saved
        if saved_project is None:
            os.environ.pop(PROJECT_DIR_VAR, None)
        else:
            os.environ[PROJECT_DIR_VAR] = saved_project
    return list(dict.fromkeys(os.path.abspath(p) for p in paths))


def held_tools():
    """[(server label, tool name)] held for approval in any pins file `--approve-changes` would
    read. Reads only; never raises. What the audit says is held NOW, from the file that holds
    it, rather than from the ledger's history of what pinning did at the time."""
    out = []
    try:
        for path in _pin_store_paths():
            if os.path.exists(path):
                out += [t for t in _ToolPins(path).pending() if t not in out]
    except Exception:
        return out
    return out


def _approve_changes():
    """`agentx-mcp --approve-changes`: accept every tool change the block-mode pin is holding.

    Approves in EVERY pins file a proxy on this machine could have written from here: the one
    `AGENTX_MCP_PINS_PATH` names, else the project store the readers resolve AND the per-user
    store. One store was not enough either way (reviews): read per-user only, a held tool in a
    project store had no way out; read the project only, one held per-user did. Names each file
    it read, and says a running proxy keeps the tool blocked until the client restarts it."""
    approved = []
    for path in _pin_store_paths():
        sys.stderr.write("[agentx-mcp] checked %s\n" % path)
        approved += _ToolPins(path).approve_pending()
    if not approved:
        sys.stderr.write("[agentx-mcp] No held tools are waiting for approval.\n")
        return 0
    # "held", not "changed": a tool whose description looked like it hides instructions waits
    # here too, and nothing about it changed.
    sys.stderr.write("[agentx-mcp] Approved %d held tool%s. Calls to %s run again once your "
                     "MCP client restarts the server:\n"
                     % (len(approved), "" if len(approved) == 1 else "s",
                        "it" if len(approved) == 1 else "them"))
    for server, name in approved:
        sys.stderr.write("  %s  (server: %s)\n" % (name, server))
    return 0


def _point_stores_at_mcp_home():
    """Point EVERY store a reader command touches at the per-user MCP home.

    Renamed from `_point_db_at_mcp_ledger` when it stopped being only about the db: the name
    described one of the things it did, which is how the missing one stayed invisible.

    The --review / --insights flags dispatch early, BEFORE the proxy-session setup further
    down that normally does this. Without it those commands open the cwd-relative default
    `.agentx.db` -- an empty file in whatever directory the user happened to be standing in --
    while the proxy writes its WOULD_BLOCK rows to ~/.agentx/mcp-ledger.db. The reader then
    prints "nothing to see" over a ledger full of catches, which is worse than an error: it
    reads as "the shield found nothing", the one wrong answer this surface must never give.

    Caught in review of #287, not by the tests, because the gate ran against an empty corpus
    where a wrong path and an empty path look identical.

    THREE stores, and the count is the lesson. Each was found only after the previous fix
    shipped looking complete:
      1. db.DB_PATH            -- get_would_block_summary(), i.e. the audit block.
      2. AGENTX_INCIDENT_DB    -- overrides._incident_db_path(), behind incident_db_census(),
                                  harvest_candidates() via _collect_candidates(), and
                                  reviewable_items(). Setting only (1) fixed the audit section
                                  and left "SAFE-PATHS YOUR WRAPPED TOOLS LEARNED" and `--review`
                                  reporting an empty store -- half a bug, fixed loudly enough
                                  to look done. (Caught on the THIRD review of #287.)
      3. AGENTX_OVERRIDES      -- overrides._overrides_path(), the ADOPTED safe-paths the
                                  "SAFE-PATHS YOUR WRAPPED TOOLS LEARNED" section actually renders,
                                  and what adopt_override() writes. Setting (1)+(2) left the
                                  audit counts correct and that section still answering off
                                  the caller's cwd, so half the screen was authoritative and
                                  half was silently empty. (Caught on the FIFTH review, by
                                  RUNNING the command from two directories -- four read-based
                                  passes over this same function missed it.)

    If a fourth resolver ever appears, it belongs here. The test that guards this asserts the
    reader and the proxy agree from two DIFFERENT working directories, which is the property
    that actually matters and the one a source grep cannot check.
    """
    try:
        from agentx_sdk import db as _db
        ledger = _mcp_ledger_path()
        _db.DB_PATH = ledger
        # Per-block verdicts stay ON here. They were switched off so a block would not be asked
        # about twice beside the policy-level verdict `_mcp_review_items` offers, but that one
        # comes from the opt-in harvest corpus, so on a default install `--review` asked about
        # nothing while the ledger held the blocks. `_mcp_review_items` now skips its policy
        # question for a policy whose blocks are asked here, which is what prevents the double.
        _db.PER_BLOCK_LEDGER_REVIEW = True
        os.makedirs(os.path.dirname(ledger) or ".", exist_ok=True)
        os.environ["AGENTX_INCIDENT_DB"] = ledger
        overrides_path = _mcp_overrides_path()
        os.makedirs(os.path.dirname(overrides_path) or ".", exist_ok=True)
        os.environ["AGENTX_OVERRIDES"] = overrides_path
    except Exception:
        pass


def _proxy_posture():
    """The posture this whole wrapped server runs under, resolved once at startup.

    🔴 THIS DOOR TELLS THE SHARED RESOLVER IT HAS NO GATEWAY LEG. The decorator's default is
    read from the rung ("a key means a gateway, so enforce"); the proxy has no gateway at all,
    so on this door a key in the host's environment is not a rung. Without `keyless_door=True`
    a developer who exported AGENTX_API_KEY for their Python agents and launched Cursor from
    that shell got every wrapped server ENFORCING, against every MCP surface's "out of the box
    it blocks nothing", with the only line saying "enforcing" on stderr, which MCP hosts
    swallow. Anything a person wrote down (AGENTX_POSTURE) still wins.

    One function rather than an inline call so a test can drive the proxy's own answer and a
    second test can check `main()` actually uses it; `main()` itself is only reachable as a
    subprocess. Same resolver object as the decorator (`test_all_three_doors...` asserts the
    identity), so the two doors still cannot disagree about anything a person set.
    """
    return _resolve_enforcement(None, keyless_door=True)


def _version_line():
    """Both versions, each named. It printed the SDK's version under the launcher's name
    (`agentx-mcp 0.5.6` for launcher 0.2.5, cold install). The SDK also ships an
    `agentx-mcp` command of its own, where no launcher package is installed."""
    try:
        from agentx_sdk import __version__ as sdk
    except Exception:
        sdk = "unknown"
    try:
        from agentx_mcp import __version__ as launcher
    except Exception:
        return "agentx-mcp, from agentx-security-sdk %s\n" % sdk
    return "agentx-mcp %s (agentx-security-sdk %s)\n" % (launcher, sdk)


def main(argv=None):
    argv = list(sys.argv[1:]) if argv is None else list(argv)

    if argv and argv[0] in ("-h", "--help"):
        sys.stderr.write(_USAGE)
        return 0
    if argv and argv[0] == "--version":
        sys.stderr.write(_version_line())
        return 0
    if argv and argv[0] == "--demo":
        # Dispatch BEFORE the proxy session setup below (stdout aliasing, ledger init,
        # atexit pulse/report): the demo is a self-contained run against a bundled stub,
        # not a wrapped server, so it must not register a session or emit a pulse.
        from agentx_sdk.mcp_demo import run_demo
        # 🔴 `--demo --audit` IS THE MIDDLE RUNG, AND IT WAS THE ONLY ONE ON THIS DOOR WITH
        # NO COMMAND. The ladder ran: `--demo` (a command), then EDIT mcp.json AND RESTART
        # YOUR CLIENT (a change in the reader's own repo), then `--audit` (a command). The
        # Python door turned the same rung into a command for the same stated reason, and
        # that argument was never inherited here. The config block the demo footer prints is
        # still how you wrap a REAL server; what it should not be is the only way to SEE
        # watch-only before deciding to wire anything up.
        return run_demo(audit="--audit" in argv[1:])
    if argv and argv[0] == "--review":
        # The uvx door installs exactly ONE console script (agentx-mcp), never `agentx`, so
        # without this an MCP user has no way to reach `agentx review` at all and the loop
        # dead-ends after the block. Same command they already have, same review code the
        # Python path uses -- this is a reachable entry point, not a second implementation.
        # Dispatched here, before the session setup, for the same reason as --demo.
        #
        # The stranded-corpus advisory is NOT printed here. It lives in execute_review, which
        # both readers go through, so it is emitted exactly once no matter which command you
        # ran. It was briefly in both places and MCP users saw the migration notice twice.
        _reader_globals("execute_review", argv[1:])
        return 0
    if argv and argv[0] == "--insights":
        # Same reachability problem as --review, and it bit harder: the AUDIT-mode banner
        # tells an operator their server is NOT protected and points at `agentx insights`
        # to see what would have been stopped. Under `uvx agentx-mcp` that command does not
        # exist, so the one moment we most need someone to look at their catches sent them
        # to a command not found. (pip install agentx-mcp does pull the SDK's `agentx`
        # script, so this only ever failed on the uvx door -- which is the door /docs
        # documents.) Same reader, same code, reachable from the entry point they have.
        _reader_globals("execute_insights", argv[1:])
        return 0
    if argv and argv[0] == "--audit":
        # 🔴 THE READER FOR THE ROWS THIS PROXY NOW WRITES (P-92). The clean-forward path
        # records an inventory row per passing call, and without this flag that data goes in
        # on the MCP door and never comes out: `agentx audit` is not on PATH under uvx, and
        # it reads a cwd-relative ledger rather than the per-user MCP one. Recording data a
        # user cannot read is worse than not recording it, so the writer and this arrived
        # together. Same reachability rule as --review / --insights above.
        _reader_globals("execute_audit", argv[1:])
        return 0
    if argv and argv[0] == "--feedback":
        # Same reachability rule as the readers above: `agentx feedback` is not on PATH
        # under uvx.
        _reader_globals("execute_feedback", argv[1:])
        return 0
    if argv and argv[0] == "--approve-changes":
        # The re-verify step the pinning block gate promises. A changed tool stays blocked on
        # every run until this accepts its new definition; before it existed, the proxy accepted
        # the change itself on the next start.
        return _approve_changes()
    # 🔴 THE BARE WORD IS THE NATURAL TYPO. Every one of the four commands above has an
    # `agentx <word>` twin on the SDK door (no dashes), so a reader switching doors -- or
    # copy-pasting a snippet meant for the other one -- types `agentx-mcp audit` out of
    # habit. Without this, that falls all the way through to `run_proxy`, which tries to
    # spawn a subprocess literally named "audit" and fails with a raw
    # "command not found: audit" / exit 127 -- indistinguishable from a real misconfigured
    # server command, and it never tells the reader they just needed two dashes.
    # Scoped to EXACTLY one bare arg: a real wrapped-server invocation always carries the
    # server's own args (`agentx-mcp npx -y @modelcontextprotocol/server-x ...`), so a
    # single bare word matching one of our own subcommand names is not a call shape any
    # real wrap uses.
    if len(argv) == 1 and argv[0] in ("demo", "review", "insights", "audit", "feedback"):
        sys.stderr.write(
            "[agentx-mcp] unknown command '%s'. Did you mean '--%s'?\n"
            "  uvx agentx-mcp --%s\n" % (argv[0], argv[0], argv[0])
        )
        return 2
    # An option this door does not know (`--status`, the SDK door's word) fell through to the
    # launch: the full watching banner, then "command not found: --status", exit 127. A real
    # server command never starts with "-", and the dispatch above has handled every option
    # this door has, so a dash here can only be a mistake. "--" is the separator, kept.
    if argv and argv[0].startswith("-") and argv[0] != "--":
        sys.stderr.write("[agentx-mcp] unknown option '%s'.\n" % argv[0])
        sys.stderr.write(_USAGE)
        return 2
    if argv and argv[0] == "--":          # explicit end-of-options separator
        argv = argv[1:]
    if not argv:
        sys.stderr.write(_USAGE)
        return 2

    # --- stdout hygiene -------------------------------------------------------
    # Capture the REAL client channel, then alias sys.stdout to stderr so no stray
    # print (ours or the SDK's) can ever land on the JSON-RPC stream.
    client_out = sys.stdout
    for stream, kwargs in ((client_out, {"encoding": "utf-8", "newline": "\n"}),
                           (sys.stdin, {"encoding": "utf-8"})):
        try:
            stream.reconfigure(**kwargs)
        except Exception:
            pass
    client_in = sys.stdin
    sys.stdout = sys.stderr

    # Drop the decorator's atexit session summary (a maintained public contract, not a
    # reach into a private symbol): it prints a box to stdout and sends a 'decorator'
    # pulse. This process is the MCP proxy — stdout stays pure JSON-RPC and it owns a
    # single, correctly-labeled 'mcp' pulse.
    import atexit
    from agentx_sdk import decorators, pulse
    decorators.suppress_atexit_summary()

    session_stats = {"integration": "mcp", "total_calls": 0,
                     "intercepts": 0, "critical_blocks": 0, "self_corrections": 0}
    # Enable the local flight-recorder ledger for THIS real run (the routing-core tests
    # build their own bare session_stats and stay ledger-free). One session-scoped trace
    # id keys the block -> recovery flip. init_db is idempotent (the decorators import
    # already ran it); repeat it here so a proxy started in a fresh CWD still has a table.
    session_stats["_trace_id"] = "mcp-" + uuid.uuid4().hex[:12]
    session_stats["_ledger"] = True
    # ENFORCEMENT LEVEL (posture) for the whole wrapped server — chokepoint parity with
    # the decorator: the SAME global AGENTX_POSTURE switch means "audit the whole
    # server" is one env line here too. In `audit` a caught tools/call is recorded
    # (WOULD_BLOCK) and FORWARDED to the real server instead of being answered with a
    # coaching error, so a team can run the shield non-blocking in staging first. Resolved
    # once at startup (a long-lived process; no per-tool override on the proxy path), through
    # `_proxy_posture`, which tells the shared resolver this door has no gateway leg.
    session_stats["_enforcement"] = _proxy_posture()
    # The same value under the key the pulse reads (`pulse._posture`), so the funnel
    # can tell a watching proxy from a blocking one without a catch having happened. One
    # resolver, one stamp per door; the decorator door stamps its own at session end.
    session_stats["posture"] = session_stats["_enforcement"]
    # Point every store at the per-user MCP home BEFORE init_db creates one, or the proxy
    # leaves a .agentx.db in whatever directory the MCP host launched it from. The proxy owns
    # this whole process, so these are set globally rather than passed around. The decorator
    # path never runs this, so its cwd-relative defaults are untouched.
    #
    # THE SAME FUNCTION THE READER CALLS, deliberately. This used to set db.DB_PATH here and
    # let _point_stores_at_mcp_home do its own thing over in the reader, which is precisely how
    # the two sides came to disagree about where adopted safe-paths live: the proxy's
    # auto-coach wrote them through the cwd-derived default while `--review` read the per-user
    # one. Two call sites computing "the same" answer separately is the bug, so there is now
    # one function and both callers use it.
    #
    # The project is decided FIRST, once, and printed with its source. Everything below
    # derives its paths from that decision.
    _resolve_mcp_project("proxy")
    _point_stores_at_mcp_home()
    for _line in _store_origin_lines():
        print("[agentx-mcp] %s" % _line, file=sys.stderr)
    try:
        init_db()
    except Exception:
        pass

    def _session_end():
        # Mirror the decorator path (decorators.py): never emit a pulse (or print
        # the value report / count a streak) from CI / automation, or wrapping a
        # server in a test harness pollutes the funnel.
        if not pulse.is_automation_context():
            _protection_report(session_stats, sys.stderr)
            pulse.on_session_end(session_stats)
    atexit.register(_session_end)

    # Resolved at session setup and always present, so this fallback is unreachable today.
    # ⚠️ THE LITERAL MATCHES THIS DOOR'S DEFAULT AGAIN, AND ONLY BECAUSE OF `_proxy_posture`.
    # For one day the default was resolved by rung here too (keyless watches, keyed enforces),
    # and this "audit" would have been right for half of installs and wrong for the other
    # half the moment the line became reachable. The proxy now tells the resolver it has no
    # gateway leg, so with nothing set this door watches whatever the key says, and "audit"
    # is the true fallback rather than a guess. If the routing core's absent-key reading
    # (`session_stats.get("_enforcement") == "audit"` is False when the key is missing) ever
    # matters, that is the other half of the same fact and is filed, not fixed here.
    _posture = session_stats.get("_enforcement", "audit")
    if _posture == "audit":
        # 🔴 TWO BRANCHES, BECAUSE WATCHING IS NOW THE DEFAULT ON THIS DOOR TOO. Twin of the
        # decorator's banner and split for the same reason: this used to fire only for an
        # operator who had set the variable, so naming it and saying "NOT protected" were both
        # statements about a choice they had made. It now fires on every wrapped server, and
        # an alarm about the state we chose for them is the first thing they would read.
        #
        # ⚠️ THE ENV BRANCH KEEPS ITS ALARM. Someone who set the variable is running a server
        # they believe is defended in a posture that defends nothing, and that is worth being
        # loud about. AGENTX_POSTURE is the one variable read (AGENTX_ENFORCEMENT removed).
        from .decorators import posture_word
        _set_name = ("AGENTX_POSTURE"
                     if posture_word(os.environ.get("AGENTX_POSTURE")) == "audit"
                     else None)
        print("[agentx-mcp] "
              "============================================================", file=sys.stderr)
        if _set_name:
            print("[agentx-mcp]  AUDIT MODE (%s=audit): destructive tool calls are "
                  "RECORDED and still RUN." % _set_name, file=sys.stderr)
            print("[agentx-mcp]  Your server is NOT protected.", file=sys.stderr)
            # The per-call screen, the twin of the WATCHING line's pointer: "what would have
            # been stopped" is a list of calls, listed there as `ran, flagged`; `--insights`
            # aggregates by policy and, on a ledger holding only would-blocks, opens on the
            # empty safe-paths state (scoped review; the same walk on the Python door).
            print("[agentx-mcp]  See what would have been stopped:  uvx agentx-mcp --audit --calls",
                  file=sys.stderr)
        else:
            # Founder copy pass: one line for the state, present tense. This used
            # to run three lines and end "so adding AgentX cannot break a server that already
            # works", a reassurance the audit screen then repeated; a banner printed on every
            # start is read many times and earns no editorial.
            print("[agentx-mcp]  WATCHING: every tool call is screened and recorded; nothing "
                  "is blocked.", file=sys.stderr)
            print("[agentx-mcp]  See what it recorded:  uvx agentx-mcp --audit", file=sys.stderr)
        # 🔴 JSON, NOT A SHELL ASSIGNMENT. This reader's posture lives in mcp.json, for a server
        # process their client spawns, and there is no shell here to prefix. `set
        # AGENTX_POSTURE=enforce` pasted into a JSON file is a syntax error. It is the same
        # defect `cli._print_posture_command`'s MCP_ENTRY branch exists to prevent, sitting on
        # the one screen EVERY MCP install sees at startup, with no gate over it.
        from agentx_sdk.decorators import MCP_POSTURE_ENV_LINE
        print("[agentx-mcp]  To block calls, not just record them, add this to the server's "
              "entry in mcp.json:", file=sys.stderr)
        print("[agentx-mcp]    %s" % (MCP_POSTURE_ENV_LINE % "enforce"), file=sys.stderr)
        print("[agentx-mcp] "
              "============================================================", file=sys.stderr)
    # "WATCHING" alone under the default banner: it has just said what watching means, and
    # a label that repeated it made the same fact land twice in five lines (founder copy
    # pass). Under the env-set banner, which says AUDIT MODE in the reader's own words, the
    # label quotes that setting so the two lines name one state.
    if _posture != "audit":
        _label = "enforcing"
    elif _set_name:
        _label = "WATCHING, set by %s=audit" % _set_name
    else:
        _label = "WATCHING"
    print("[agentx-mcp] AgentX shield active (%s), wrapping: %s"
          % (_label, " ".join(argv)), file=sys.stderr)
    return run_proxy(argv, client_in=client_in, client_out=client_out,
                     session_stats=session_stats, close_client_on_child_exit=True)


if __name__ == "__main__":
    sys.exit(main())
