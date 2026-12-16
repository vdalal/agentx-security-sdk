"""
Anonymous usage pulse — ON by default, one-line opt-out.

Sends a tiny, abstract daily heartbeat — SDK version, OS family, Python minor, and
session COUNTS — so we can see activation and retention that anonymous PyPI download
numbers structurally cannot show (downloads have no per-install join key, so they can
never tell you whether one developer came back and kept updating).

Default ON with a one-time transparency notice — the "notify + opt-out" posture used
by Next.js / Homebrew analytics. The first activated run prints exactly what is shared
(anonymous version/OS/counts, never code or data) and how to turn it off. Two explicit
decisions are always honored above the default: ``AGENTX_TELEMETRY=off`` (env/.env),
and a "no" a developer gave to the legacy first-run prompt (stored in pulse.json).

Hard rules (asserted by test_pulse.py):
  * Never sends payloads, queries, CoT, args, paths, hostnames, usernames, keys.
  * Only the fields in ``_ALLOWED_KEYS`` / ``_ALLOWED_SESSION_KEYS`` ever leave.
  * Fire-and-forget: never raises, never hangs the agent, fails open offline.
  * stdlib-only (the 0.3.1 import-safety lesson) — no ``requests`` at import.
  * One explicit off always wins: ``AGENTX_TELEMETRY=off`` (env/.env) silences
    everything, and a prior declined prompt is never overridden by the default.
  * Test and CI runs are excluded entirely — even when on — because they are
    mechanical automation, not developer adoption (see is_automation_context).

The receiver is the control plane's ``POST /api/pulse`` (ui/app/api/pulse/route.ts),
resolved from CONTROL_PLANE_URL by ``_endpoint`` — the gateway is not in the path.
"""
import json
import os
import platform
import sys
import tempfile
import threading
import time
import urllib.request
import uuid
from urllib.parse import urlencode
from datetime import date, datetime, timezone
from pathlib import Path
import builtins as _builtins


def print(*args, **kwargs):  # noqa: A001
    """The notice and the nudge print inside the developer's own process, whose stdout may be a
    stdio MCP server's JSON-RPC stream: stderr, as everything decorators.py prints."""
    if kwargs.get("file") is None:
        kwargs["file"] = sys.stderr
    _builtins.print(*args, **kwargs)

from .links import DISCORD_URL  # canonical community link (leaf module, stdlib-safe)

# Anonymous, machine-local identity + send bookkeeping. NOT derived from
# hostname / MAC / username / path — a random token that only says "this
# install came back", never "who".
_PULSE_FILE = Path.home() / ".agentx" / "pulse.json"

# A plane-less `local` install has no CONTROL_PLANE_URL, so the default target is
# the public plane's /api/pulse. linked/cloud installs derive the endpoint from
# their own CONTROL_PLANE_URL instead (see _endpoint) — no pulse-specific var.
# MUST be the CANONICAL www host: the bare apex (agentx-core.com) issues a 307 ->
# www, and urllib refuses to follow a 307 for a POST (it raises HTTPError), so a
# default pointed at the apex silently drops every plane-less cold-install pulse.
_DEFAULT_ENDPOINT = "https://www.agentx-core.com/api/pulse"

_DEBOUNCE_SECONDS = 24 * 60 * 60   # at most one pulse per install per day
_TIMEOUT = 1.0                     # seconds — best-effort; bounds the atexit wait

# The complete set of keys that may leave the machine — the privacy contract.
# test_payload_emits_exactly_the_allowlist asserts build_payload emits EXACTLY
# these (not a subset), so this list and what we send can't drift apart.
# KEEP IN SYNC WITH the defense-in-depth mirror in ui/app/api/pulse/route.ts
# (projectPulse + SESSION_ALLOWLIST). Note the route renames `ts`->`pulse_ts` and
# splits had_block/first_block_ever (booleans) out from the count keys.
_ALLOWED_KEYS = {"install_id", "sdk_version", "python", "os", "first_seen", "ts",
                 "mode", "gateway_present", "reasoning_enabled", "contributed",
                 "block_category", "integration", "session", "ran_audit_report",
                 # `posture`: which way this install runs, "audit" or
                 # "enforce", a closed two-value vocab. Until this the funnel could tell a
                 # watching install from a blocking one ONLY when something was caught
                 # (would_blocks vs intercepts); an install whose agent behaved looked the
                 # same either way, and since watching is the default that was most of them.
                 # `rules_adopted`: how many detection rules this install has adopted, a
                 # count of rows in its policy store. Names stay on disk.
                 "posture", "rules_adopted",
                 # `team_rules`: active team rules in the project's `.agentx/team-rules.json`;
                 # `team_rule_matches_7d`: calls one of them matched in the last 7 days. Both
                 # counts, sent by the hook only (the door that checks team rules), else null.
                 "team_rules", "team_rule_matches_7d"}
_ALLOWED_SESSION_KEYS = {
    "tools_monitored", "intercepts", "critical_blocks",
    "human_escalations", "self_corrections", "would_blocks",
    "had_block", "first_block_ever", "shield_failopens",
    # Calls this session that were the shape of an adopted rule. A count; NOT a
    # would-block (a rule match is recorded in every posture and never blocks) and never
    # folded into one. Excludes our own demo, like would_blocks.
    "rule_matches",
    # P-107. `had_block` and `first_block_ever` cannot tell OUR canned demo from the
    # developer's own agent -- `agentx demo` wraps a tool, gets blocked and self-corrects,
    # so it moves every counter a real install moves. This is the one signal that answers
    # "has anyone ever seen us catch something in code THEY wrote". A boolean, never an
    # agent name: the id that decides it stays on their disk. See decorators._note_own_agent_block.
    "own_agent_block",
    # This session ran `agentx demo`. The demo moves had_block, intercepts and
    # first_block_ever exactly as a real agent does, so every activation count was a
    # guess about how much of it was us. A boolean about our own command; nothing about
    # the developer's code.
    "demo_session",
    # P-92. COUNTS ONLY -- the tool NAMES that produced them stay on the user's disk, in the
    # same class as the raw payload we refuse. `audit_calls` is the first signal that can
    # distinguish "wired us in and ran a real agent" from "installed and never ran", because
    # every existing counter needs something to have been CAUGHT before it moves, and the
    # population this rung is aimed at is precisely the one nothing catches.
    "audit_calls", "audit_tools",
}


_env_overlay = None


def _env(key):
    """Resolve an AGENTX_* var from the process env, falling back to the project
    `.env` (via the stdlib-only envfile reader). Without this, a flag placed in `.env` —
    exactly where .env.example tells users to put AGENTX_TELEMETRY — would silently no-op
    unless the host app happened to call load_dotenv(). Cached after first read. Never
    raises (telemetry must never break a run).

    ⚠️ THIS DOCSTRING USED TO SAY "the SDK runtime does not auto-load `.env`", WHICH WAS THE
    REASON THIS FUNCTION EXISTED AND IS NO LONGER TRUE: `client.gateway_url` reads it too
    now, through `envfile.resolve_env`. What is still true is the part that matters here —
    this one reads UP THE TREE (`include_parent=True`) while the gateway URL does not,
    because failing to see an opt-out and failing to see a destination are harms in opposite
    directions. The note above the two caches in envfile.py is the long version.

    🔴 BLANK IS A VALUE HERE, AND IT IS THE OPPOSITE OF THE RULE `resolve_env` USES. An
    attempt to make the two agree broke `test_disabled_for_falsey_values[]` immediately, and
    the test was right: `AGENTX_TELEMETRY=` exported empty is in this product's falsey list
    alongside `off`, `false`, `0` and `no`, so an empty export is an explicit REFUSAL. For a
    destination, blank means "nothing configured, keep looking"; for a consent flag, blank
    means "no". Treating them the same here would have read a refusal as silence and fallen
    through to the default, which is ON. Two settings, two meanings of empty, and the rule
    belongs to the question rather than to the reader."""
    val = os.environ.get(key)
    if val is not None:
        return val
    global _env_overlay
    if _env_overlay is None:
        try:
            from .envfile import dotenv_overlay  # stdlib-only — no requests at atexit
            # `include_parent=True` is the OPT-OUT direction and is deliberate: a refusal
            # written at a repo root must still be seen by an agent running in a
            # subdirectory. The gateway URL is read the other way; the note above the two
            # caches in envfile.py says why they differ.
            _env_overlay = dotenv_overlay(include_parent=True)
        except Exception:
            _env_overlay = {}
    # `_env_overlay` IS KEPT AS ITS OWN NAME, not replaced by a call to the shared
    # reader, because seven tests monkeypatch it to `{}` to stop a real ./.env bleeding
    # into a pulse assertion. Reaching past it would disarm that isolation silently and
    # every one of those tests would still pass on a machine with no ./.env. The rule
    # (env, then .env) now lives once in envfile.resolve_env; this holds the seam.
    return _env_overlay.get(key)


def _truthy(val):
    return str(val or "").strip().lower() in ("1", "true", "on", "yes")


def telemetry_enabled(state=None):
    """True unless the developer explicitly opted out. Default ON (notify + opt-out).

    Precedence, so the two explicit decisions always beat the default:
      * AGENTX_TELEMETRY (env/.env) — an explicit override the user sets themselves,
        which ALWAYS wins when present (``off`` silences everything; ``on`` is a
        team-wide commit of the default).
      * a recorded answer to the legacy first-run prompt (``consent_prompted`` in
        ~/.agentx/pulse.json) — honored so a developer who already said "no" is
        never flipped back on by the new default.
      * otherwise ON — the default-on policy this module now ships with.
    ``state`` may be passed to avoid re-reading pulse.json when the caller already
    loaded it."""
    explicit = _env("AGENTX_TELEMETRY")
    if explicit is not None:
        return _truthy(explicit)
    if state is None:
        state = _load_state()
    if state.get("consent_prompted"):
        return bool(state.get("telemetry_consent", False))
    return True


def _is_http(url):
    return bool(url) and url.lower().startswith(("https://", "http://"))


def _endpoint():
    """Resolve where the pulse goes — reusing the SDK's existing control-plane var
    rather than a pulse-specific one:
      1. {CONTROL_PLANE_URL}/api/pulse — follow the plane the SDK is already
         pointed at (any mode), so a configured plane receives its own pulses
         instead of the public host. /api/pulse is the canonical receiver on every
         plane; the gateway is not in the pulse path.
      2. the public default — for the cold, plane-less `local` install the pulse
         exists to capture (it has no CONTROL_PLANE_URL by definition).
    Only http(s) is accepted; any other scheme (file://, ftp://, …) is ignored so a
    stray/hostile CONTROL_PLANE_URL can't redirect the install_id-bearing pulse to
    an arbitrary sink."""
    plane = (_env("CONTROL_PLANE_URL") or "").strip()
    if _is_http(plane):
        base = plane.rstrip("/")
        # Idempotent: if the value already points at the route, don't double the
        # path (a CONTROL_PLANE_URL ending in /api/pulse would otherwise become
        # …/api/pulse/api/pulse → silent 404, swallowed by _post).
        return base if base.endswith("/api/pulse") else base + "/api/pulse"
    return _DEFAULT_ENDPOINT


def _mode():
    """Resolve the coarse data-plane mode (local | cloud) for the funnel.

    Mirrors the resolution used by the CLI (cli.py) and the gateway/UI
    (mode_config.py / mode.ts) for every value they accept: explicit AGENTX_MODE
    wins (`linked`, now gone, is read as local); else legacy
    AGENTX_ALLOW_PAYLOAD_SYNC=true => cloud; else local. An AGENTX_MODE naming no
    mode stops the gateway and the CLI warns; the pulse never raises, so it
    falls back like an unset one. A CONTROL_PLANE_URL
    alone no longer makes a mode. This is a coarse fact (same privacy class as
    os/python): it names the install's adoption STAGE, not the developer. Older
    SDKs still send "linked", and /api/pulse keeps accepting it. Never raises."""
    try:
        mode = (_env("AGENTX_MODE") or "").strip().lower()
        if mode in ("local", "cloud"):
            return mode
        if mode == "linked":
            return "local"
        if _truthy(_env("AGENTX_ALLOW_PAYLOAD_SYNC")):
            return "cloud"
        return "local"
    except Exception:
        return "local"


def _sdk_version():
    """Best-effort version read; never raises."""
    try:
        from importlib.metadata import PackageNotFoundError, version
        try:
            return version("agentx-security-sdk")
        except PackageNotFoundError:
            pass
    except Exception:
        pass
    try:
        from agentx_sdk import __version__
        return __version__
    except Exception:
        return "unknown"


def _load_state():
    try:
        with open(_PULSE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def _save_state(state):
    try:
        parent = Path(_PULSE_FILE).parent
        parent.mkdir(parents=True, exist_ok=True)
        # Atomic write. A torn pulse.json — a crash mid-write, or two SDK processes
        # exiting at once — is read back as {} by _load_state, which then re-mints
        # install_id AND drops a recorded telemetry opt-out (consent_prompted), silently
        # flipping an opted-out install back to default-on. Writing to a unique temp file
        # in the same dir and os.replace-ing it (atomic on POSIX and Windows) means a
        # reader only ever sees a complete file. record_protection made this a
        # once-per-active-session writer, so the previously-rare torn window is worth
        # closing. (Concurrent writers still last-writer-wins a lost update — benign for a
        # cosmetic streak; the pulse's own debounced fields were already exposed to that.)
        fd, tmp = tempfile.mkstemp(dir=str(parent), prefix=".pulse-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(state, f)
            os.replace(tmp, _PULSE_FILE)
        except Exception:
            try:
                os.unlink(tmp)
            except Exception:
                pass
            raise
    except Exception:
        pass


def _ensure_identity(state):
    """Mint a stable random install_id + first_seen date on first ever run."""
    if not state.get("install_id"):
        state["install_id"] = str(uuid.uuid4())
    if not state.get("first_seen"):
        state["first_seen"] = date.today().isoformat()
    return state


def mark_contributed(state=None, cursor=None):
    """Record that this install reached the CONTRIBUTE funnel stage — called by
    `agentx push`/`sync` after a contribution POST succeeds. STICKY: once True it
    stays True. Mints the anonymous identity so the flag joins the funnel by
    install_id, and writes ONLY pulse.json. ``cursor`` (the gateway's contribution
    high-water mark) is persisted as ``last_contributed_cursor`` so the next push
    pulls only NEW incidents (the contribution delta) instead of re-sending the whole
    projection. Never raises (telemetry must never break the contribution flow)."""
    try:
        if state is None:
            state = _load_state()
        _ensure_identity(state)
        state["contributed"] = True
        state["last_contributed"] = date.today().isoformat()
        if cursor:
            state["last_contributed_cursor"] = cursor
        _save_state(state)
    except Exception:
        pass


def mark_audit_report_run(state=None):
    """Record that a human ran `agentx audit` — the P-92 rung being climbed. STICKY.

    The conversion the funnel is missing is not "did audit record something", which the
    session counts now answer, but "did anyone LOOK". Those are two processes: the agent run
    writes the inventory, the report reads it, and only the second one is a person choosing
    to take the next step. Same shape and stickiness as mark_contributed.

    Never raises: this is called from a reader command whose job is to print a screen, and
    telemetry must never be the reason that screen fails.

    🔴 EXCLUDED FROM AUTOMATION, like every other genuine-usage signal. This flag is the
    CONVERSION EVENT the P-92 funnel is built around and it is STICKY, so one CI job or one
    contributor's `pytest` marks that install as having climbed the rung permanently -- and
    the rung can never be un-climbed to correct it. `record_protection` and `maybe_emit_nudge`
    already refuse in automation on exactly this reasoning; this writer shipped without the
    gate rather than with a decision to skip it.
    """
    try:
        if is_automation_context():
            return
        if state is None:
            state = _load_state()
        _ensure_identity(state)
        state["ran_audit_report"] = True
        state["last_audit_report"] = date.today().isoformat()
        _save_state(state)
    except Exception:
        pass


def _had_block(session_stats):
    return bool(session_stats.get("intercepts", 0) or session_stats.get("critical_blocks", 0))


# NOTE: there is deliberately no activity gate. Since the funnel needs the
# download→ran→activated denominator, the pulse fires once daily whenever the SDK
# ran at all (even a bare import that wrapped nothing); ``tools_monitored`` rides
# along in every payload so the funnel can still separate "ran" (any pulse) from
# "activated" (tools_monitored>0) downstream.


def _is_default_on(state=None):
    """True when telemetry is active purely by the default-on policy — the developer
    has neither set AGENTX_TELEMETRY (env/.env) nor answered the legacy prompt. Only
    these installs get the one-time transparency notice; an explicit opt-in (or a
    prior prompt answer) already knows. Never raises."""
    if _env("AGENTX_TELEMETRY") is not None:
        return False
    if state is None:
        state = _load_state()
    return not state.get("consent_prompted", False)


# Test runners and CI are mechanical, repetitive automation — NOT developer
# adoption — so they would pollute the activation/retention funnel. We exclude
# them from telemetry entirely, regardless of opt-in (the same mental model as
# never sending pytest data). A genuine production deployment is non-interactive
# but is NOT automation, so it is deliberately NOT excluded here — only test
# frameworks and CI environments are.
_CI_ENV_VARS = (
    "CI", "CONTINUOUS_INTEGRATION", "GITHUB_ACTIONS", "GITLAB_CI", "JENKINS_URL",
    "CIRCLECI", "TRAVIS", "BUILDKITE", "TF_BUILD", "TEAMCITY_VERSION",
    "BITBUCKET_BUILD_NUMBER", "APPVEYOR", "DRONE", "CODEBUILD_BUILD_ID",
)


def _is_ci():
    return any(os.environ.get(v) for v in _CI_ENV_VARS)


def _is_dev_env():
    """True when the developer explicitly flags this as a dev/test environment via
    AGENTX_ENV (development|dev|test), so their OWN runs don't pollute the activation
    funnel. A first-class, documented funnel opt-out distinct from AGENTX_TELEMETRY=off
    (which is the privacy switch): AGENTX_ENV=development means "this run is not real
    adoption signal", the same class as CI/pytest. The operator and contributors set it
    on their own machines so an internal footprint can't inflate the funnel. Reads
    env + .env (via _env). Never raises."""
    return str(_env("AGENTX_ENV") or "").strip().lower() in ("development", "dev", "test")


# The machine-level twin of AGENTX_ENV. BACKLOG P-104.
#
# 🔴 THE SWITCH ONLY WORKED IN ONE FOLDER. `_is_dev_env` reads AGENTX_ENV from the process
# env and from the `.env` beside the CURRENT DIRECTORY, and ours lives in the repo. So the
# exclusion worked from C:\Projects\agentX and silently did nothing anywhere else --
# including a brand new empty folder, which is exactly where the founder tests the product
# because that is what a first-time user sees. Every one of those runs was recorded as a
# real person reaching us, and one of the flags it sets (ran_audit_report) never resets.
#
# The cost is not one wrong number: we have written in several places that we have never
# seen a real outside user reach the product, so the first time that number is not zero we
# would not be able to tell which it was.
#
# Beside pulse.json, so the fact travels with the MACHINE rather than the directory.
_INTERNAL_MARKER = Path.home() / ".agentx" / "internal"


def _is_test_run():
    """True when this process is a pytest run.

    Its own function so a TEST CAN SWITCH IT OFF. Every other exclusion branch is
    unreachable from inside the suite otherwise: this one is always true here, so
    `is_automation_context()` returns True no matter what the others answer, and a test
    written against them passes without exercising them. That is not hypothetical -- the
    first version of the machine-marker test asserted True in a folder with no flag set and
    stayed green with the marker lookup deleted entirely."""
    return "pytest" in sys.modules or bool(os.environ.get("PYTEST_CURRENT_TEST"))


def _machine_marked_internal():
    """True when this machine has been marked as ours. Never raises."""
    try:
        return _INTERNAL_MARKER.exists()
    except Exception:
        return False


def _mark_machine_internal():
    """Remember that this machine is ours, so the next run in any directory knows.

    🔴 ONLY EVER CALLED FOR AN EXPLICIT AGENTX_ENV, never for pytest or CI. A developer
    running their OWN test suite with our SDK imported trips the pytest branch, and marking
    their machine on that basis would delete a real user from the funnel permanently and
    silently -- the same false positive that is the worse direction on the web side. An
    explicit AGENTX_ENV=development is a statement a person made about their machine; a
    pytest import is not."""
    try:
        _INTERNAL_MARKER.parent.mkdir(parents=True, exist_ok=True)
        if not _INTERNAL_MARKER.exists():
            _INTERNAL_MARKER.write_text(
                "This machine is flagged as ours, so its runs stay out of the activation\n"
                "funnel from any directory (AGENTX_ENV only reaches the folder it sits in).\n"
                "Delete this file to be counted as an ordinary install again.\n",
                encoding="utf-8",
            )
    except Exception:
        pass


def is_automation_context():
    """True when this run is a test/CI invocation, an explicitly-flagged dev environment
    (AGENTX_ENV=development|dev|test), or a machine we have marked as ours — i.e. NOT
    genuine developer/usage signal. Such runs are excluded from telemetry (and the
    protection streak / nudge) even when opted in, so an operator's or contributor's own
    machine can't inflate the activation funnel. Never raises."""
    try:
        # Checked first, and it PERSISTS: an explicit AGENTX_ENV is the one signal that
        # says something about the machine rather than about this invocation, so it is
        # promoted to a machine fact and every later run in every other folder inherits it.
        #
        # 🔴 BUT NOT FROM A TEST OR CI RUN, AND AGENTX_ENV ALONE DOES NOT SETTLE THAT.
        # `_is_dev_env` reads AGENTX_ENV from the `.env` beside the CURRENT DIRECTORY, and
        # THIS REPO'S `.env` sets AGENTX_ENV=development -- so a plain `pytest sdk_tests/`
        # from a clone satisfied the branch above and wrote the marker into the developer's
        # REAL home directory, on the first run, before any test declared anything. That is
        # precisely the false positive _mark_machine_internal's own docstring forbids ("a
        # developer running their OWN test suite ... would delete a real user from the funnel
        # permanently and silently"), arriving through the .env rather than through the
        # pytest branch. A marked machine never un-marks itself, so the cost is permanent and
        # the file is one nobody knows to look for.
        #
        # The exclusion itself still applies (True below either way); only the PERSISTING of
        # it is withheld, because a test process is not a person making a statement about
        # their machine. `.env.example` documents the sticky behaviour for the real case.
        if _is_dev_env():
            if not (_is_test_run() or _is_ci()):
                _mark_machine_internal()
            return True
        return _is_test_run() or _is_ci() or _machine_marked_internal()
    except Exception:
        return False


def _note_first_block(session_stats, state=None):
    """Record that this install's first block has happened (when we're NOT sending),
    so a later opt-in reports first_block_ever=False instead of misattributing the
    activation moment to that post-opt-in session. Never raises."""
    try:
        if not _had_block(session_stats):
            return
        if state is None:
            state = _load_state()
        if not state.get("first_block_recorded"):
            state["first_block_recorded"] = True
            _save_state(state)
    except Exception:
        pass


def notice_lines(integration="decorator"):
    """The one-time transparency notice, as lines. One home for the words: printed by
    `_show_notice`, and shown in the Claude Code window by the hook door, whose stdout at
    session end nobody sees."""
    # DOOR-AWARE. This is the FIRST thing a new install ever prints, and it ran on both
    # surfaces while naming `agentx demo` -- a command an MCP user does not have, because
    # uvx and pipx install the `agentx-mcp` script only. So the very first sentence AgentX
    # said to an MCP user was an instruction that fails. `integration` is the same coarse
    # value the pulse already carries, so this needs no new signal.
    _try_it = ("uvx agentx-mcp --demo" if integration == "mcp" else "agentx demo")
    return [
        " AgentX shares an ANONYMOUS usage signal by default, such as the",
        " SDK version, OS and counts. Never your code, queries, or data.",
        " Opt out anytime:  AGENTX_TELEMETRY=off",
        f" New here? Try:  {_try_it}   ·   Questions/feedback: {DISCORD_URL}",
    ]


def _mark_notice_shown(state):
    state["notice_shown"] = True
    _ensure_identity(state)
    _save_state(state)


def take_notice_if_due(integration):
    """The notice text if this install still owes it (telemetry on by default and never
    shown), marked shown as it is returned; else None. For a door that shows the text itself.

    Claude Code runs hooks in parallel, so two calls at the start of a first session can both
    read "not shown yet". Only the one that wins an exclusive create of a claim file beside
    pulse.json returns the text. A claim older than a minute is stale (pulse.json was reset
    since, or the winner died before marking it shown) and is taken over, so it can never hide
    the notice for good. Known limit, accepted: just after a stale claim, with three first
    calls in parallel, a fresh claim being put back leaves a moment with none, and a third call
    can show the notice a second time. Never raises."""
    try:
        state = _load_state()
        if (telemetry_enabled(state) and _is_default_on(state)
                and not state.get("notice_shown", False) and _claim_notice()):
            _mark_notice_shown(state)
            return "\n".join(line.strip() for line in notice_lines(integration))
    except Exception:
        pass
    return None


_NOTICE_CLAIM_STALE_S = 60


def _claim_notice():
    claim = str(_PULSE_FILE) + ".notice-claim"
    for _ in range(3):
        try:
            Path(claim).parent.mkdir(parents=True, exist_ok=True)
            os.close(os.open(claim, os.O_CREAT | os.O_EXCL | os.O_WRONLY))
            return True
        except FileExistsError:
            pass
        try:
            if time.time() - os.path.getmtime(claim) < _NOTICE_CLAIM_STALE_S:
                return False
            # Two processes can both judge the claim stale. Moving it aside is a rename only
            # one of them wins; the age is checked again on the file actually moved, so a
            # fresh claim another process just made is put back, never taken.
            aside = "%s.%s" % (claim, uuid.uuid4().hex)
            os.rename(claim, aside)
        except FileNotFoundError:
            continue                          # gone already: try to create it again
        except OSError:
            return False
        try:
            if time.time() - os.path.getmtime(aside) < _NOTICE_CLAIM_STALE_S:
                try:
                    os.rename(aside, claim)
                except OSError:
                    os.remove(aside)          # a newer claim is in place; that one stands
                return False
            os.remove(aside)
        except OSError:
            return False
    return False


def _show_notice(state=None, integration="decorator"):
    """Print the one-time transparency notice for a default-on install and mark it
    shown (``notice_shown`` in ~/.agentx/pulse.json) so it never repeats. This is the
    disclosure half of the notify + opt-out posture: the developer is told what is
    shared and how to turn it off BEFORE the first pulse leaves. Mints the anonymous
    identity. Writes ONLY pulse.json — never ./.env. Never raises."""
    try:
        if state is None:
            state = _load_state()
        print("\n" + "─" * 60)
        for line in notice_lines(integration):
            print(line)
        print("─" * 60)
        _mark_notice_shown(state)
    except Exception:
        pass


_NUDGE_MIN_INTERVAL_S = 7 * 86400   # show the Recover CTA at most ~weekly per install


def _should_emit_nudge(session_stats, state, now):
    """Pure decision for the keyless-block -> Recover CTA. Show only when this session
    hit a block but never reached a gateway (rung-0 keyless), the install has NEVER
    reached a gateway (so a Recover user whose gateway was merely DOWN this session is
    not nagged), and we have not shown it within _NUDGE_MIN_INTERVAL_S (no per-session
    nag). Pure: no I/O, fully testable."""
    if not (session_stats.get("critical_blocks", 0) > 0 and not session_stats.get("gateway_reached")):
        return False
    if state.get("ever_gateway"):
        return False
    return (now - (state.get("last_nudge_ts") or 0)) >= _NUDGE_MIN_INTERVAL_S


def maybe_emit_nudge(session_stats):
    """Print the one-line Recover CTA at the activation moment (a keyless block). Owns
    its own pulse.json bookkeeping: a sticky ``ever_gateway`` (set the moment an install
    reaches a gateway, so future down-sessions don't re-nag) + a ``last_nudge_ts``
    debounce. Excluded from automation/CI. A static CTA — sends and tracks NOTHING,
    independent of telemetry consent. Never raises."""
    try:
        if is_automation_context():
            return
        state = _load_state()
        changed = False
        if session_stats.get("gateway_reached") and not state.get("ever_gateway"):
            state["ever_gateway"] = True
            changed = True
        now = time.time()
        if _should_emit_nudge(session_stats, state, now):
            print("─" * 60)
            # No tier names (a stranger has never read them), and the link the reader of this
            # line can use: a free key is self-serve at /gateway; #request-access now lands on
            # the engineering-team offer.
            print(" ▶ That was AgentX on this machine: it stopped the call and told your")
            print("   agent the safe way to do it. With a free AgentX key, your gateway also")
            print("   holds the biggest calls for a person and writes the file a security")
            print("   reviewer asks for.")
            print("   Get a key: agentx-core.com/gateway")
            print(f"   Community: {DISCORD_URL}")
            state["last_nudge_ts"] = now
            changed = True
        if changed:
            _save_state(state)
    except Exception:
        pass


# --- OPT-IN FEEDBACK -----------------------------------------------------------
# Nothing identifying leaves an install, so we have no way to reach anyone who uses us.
# `agentx feedback` builds a link the person can open themselves: a pre-filled public issue
# they decide whether to submit. Nothing is sent from here.

FEEDBACK_ISSUES_URL = "https://github.com/vdalal/agentx-security-sdk/issues/new"
def feedback_url(door="python"):
    """The pre-filled issue link. It carries the SDK version and the door, and nothing from
    the agent: no call, no payload, no tool name, no ledger row."""
    body = ("**What did AgentX catch or miss?**\n\n\n"
            "**What is your agent built with?** (framework, MCP server, model)\n\n\n"
            "**Did anything get in your way?**\n\n\n"
            "**May we reply here to follow up?** (yes / no)\n\n"
            "---\nagentx-security-sdk %s, %s door\n" % (_sdk_version(), door))
    return FEEDBACK_ISSUES_URL + "?" + urlencode({"title": "Feedback: ", "body": body})


# --- LOCAL-ONLY protection streak (the session-end value report) -------------
# Bookkeeping for the "here's what I protected" report both integration surfaces
# print at session end (the decorator's atexit summary, agentx-mcp's exit
# report). LOCAL by construction: the fields live in ~/.agentx/pulse.json but
# are NOT in _ALLOWED_KEYS, and build_payload reads only its explicit keys, so
# they can never ride the pulse (test_pulse pins this).


def _as_int(value, default=0):
    """Coerce a possibly-corrupt persisted value to int, self-healing to ``default``
    on anything non-numeric. pulse.json is a user-editable file, so a hand-edited or
    foreign-written ``streak_days: "3 days"`` must not raise and permanently brick the
    streak (a bare int() inside record_protection's try would return None every session
    thereafter and never repair the field). Never raises."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def record_protection(session_stats, state=None, today=None):
    """Update the local protection streak for a session that actually monitored at
    least one call, and return what the session-end value report shows:
    ``{"streak_days", "protected_sessions", "since"}``.

    Streak semantics (calendar days, local clock): consecutive days with at least
    one session that ran AgentX over a call. A same-day session keeps the streak, the
    first session on the NEXT day extends it, a gap (or clock weirdness) resets it to 1.
    ``protected_sessions`` (the state key is historical; a WATCHING session counts too,
    and the printed line says "session(s)") counts every qualifying session since install; ``since``
    is the first day protection was counted (0.4.6+), NOT the older install-identity
    date, so the report never overstates the protection window.

    Returns None (and writes nothing) for an idle session (nothing monitored), in
    automation/CI (a test harness run is not protection the developer experienced,
    and counting it would fake the streak, same rule as the pulse/nudge), or on any
    error. ``today`` is injectable for tests (a datetime is normalized to its date).
    Never raises.

    Known coarse edges (deliberate, both fail conservative): a long-lived process
    (an editor-integrated MCP proxy up for days) samples the date once, at exit, so a
    multi-day run counts as its exit day; and a fully fail-open/bypassed session with
    calls>0 still counts (the signal is "you ran AgentX", matching how tools_monitored
    defines activation elsewhere). Neither ever over-claims a streak."""
    try:
        if is_automation_context():
            return None
        if _as_int(session_stats.get("total_calls", 0)) <= 0:
            return None
        if state is None:
            state = _load_state()
        _ensure_identity(state)
        if isinstance(today, datetime):       # a datetime would poison last_protected_day
            today = today.date()               # (fromisoformat rejects it next session)
        today = today or date.today()
        today_iso = today.isoformat()
        last = state.get("last_protected_day")
        streak = _as_int(state.get("streak_days"))
        if last == today_iso:
            streak = max(streak, 1)      # same-day session: keep (never zero) the streak
        else:
            gap = None
            try:
                if last:
                    gap = (today - date.fromisoformat(str(last))).days
            except Exception:
                gap = None
            streak = streak + 1 if gap == 1 else 1
        # The day protection COUNTING began (0.4.6+), sticky. Distinct from first_seen
        # (the install-identity date, possibly months earlier) so "since" is honest.
        if not state.get("first_protected_day"):
            state["first_protected_day"] = today_iso
        state["streak_days"] = streak
        state["last_protected_day"] = today_iso
        state["protected_sessions"] = _as_int(state.get("protected_sessions")) + 1
        _save_state(state)
        return {
            "streak_days": streak,
            "protected_sessions": state["protected_sessions"],
            "since": state["first_protected_day"],
        }
    except Exception:
        return None


def format_protection_line(protection, posture=None, blocked=0):
    """The canonical streak phrase shown by BOTH session-end surfaces (the decorator
    summary and the agentx-mcp report), so the wording cannot drift across the two
    integration paths (the same anti-drift discipline as the shared detector /
    org-override helpers). Takes record_protection's return dict plus the session's
    resolved ``posture`` ('audit' | 'enforce') and how many calls it ``blocked``; each
    surface adds only its own prefix, and the posture-to-wording decision is made HERE,
    once, rather than by each caller.

    🔴 "session(s)", NOT "protected session(s)". A founder walk of the MCP door read
    "protection streak: 1 day(s) | 2 protected session(s)" after two runs in which the
    proxy was WATCHING and the DROP TABLE reached the server both times. Nothing was
    protected in them. The count is of sessions that ran AgentX (that is the activation
    signal `record_protection` documents), and the noun now says so. When THIS session
    watched AND blocked nothing, the line says that too, so a reader cannot take the
    streak as evidence of blocking. Watching sessions DO count toward the streak, by founder
    decision: the streak exists to bring a developer back for a second session, and under the
    watching default nearly every session is a watching one, so a streak of enforcing sessions
    only would read zero for almost everyone and the hook would be dead on arrival. The count is
    "sessions you ran AgentX over a call", the line says so, and a watching session says it
    watched.

    ⚠️ BOTH CONDITIONS, because the ambient posture is not the whole story: a keyless run
    whose one dangerous tool is pinned `posture="enforce"` resolves to 'audit' at exit and
    still blocked twice, and "nothing was blocked" under an "Intercepts: 2" line is the
    self-contradiction this whole change exists to remove. With a pin in play the clause
    is simply left off; the noun "session(s)" already claims nothing."""
    line = ("%d day(s) | %d session(s) since %s"
            % (protection["streak_days"], protection["protected_sessions"],
               protection["since"]))
    if posture == "audit" and not blocked:
        line += " (this session watched; nothing was blocked)"
    return line


# --- OFFLINE STALENESS NOTICE ------------------------------------------------
# The SDK is the LEAF package: pip has no concept of "minimum version of myself",
# so nothing can pull an already-installed old copy forward. (The agentx-mcp
# floor only reaches installs that arrive THROUGH agentx-mcp.) A pinned install
# keeps running whatever shield it shipped with, missing every enforcement fix
# since, and we have no way to contact it — the pulse is anonymous. This is the
# only channel that reaches it: once a build is old enough, it nags ITSELF.
#
# Deliberately OFFLINE. No PyPI query, no new outbound destination, works
# airgapped, and it is independent of telemetry consent, so a developer who
# opted OUT of the pulse still hears about a security release. The price of
# being offline is that it cannot name the current version, only report that
# this build is old — which is the actionable half anyway.
#
# THRESHOLD is tuned to the RELEASE CADENCE, not to a round number of days. We ship
# roughly every 1-2 days in active development, so even a 7-day-old build is already
# several releases and possibly an enforcement fix behind. 7 days surfaces the
# `pip install --upgrade` nudge sooner: the whole value of this channel is reaching a
# pinned install BEFORE it misses a security fix, and at this cadence a week is already stale.
#
# The one hazard of an age-only signal is a release DROUGHT longer than the
# threshold: it can nag a developer who is already current -- no newer release
# exists, but the offline notice cannot know that (it only reports "this build is N
# days old", which stays literally true). At 7 days that window is tighter than at
# 15, an ACCEPTED tradeoff for the earlier nudge. REVISIT (raise it back up) if the
# cadence slows to a stable maintenance line and the notice becomes wallpaper.
#
# Self-clearing: upgrading resets the age to 0, so the only developers who keep
# seeing it are the ones who have not upgraded, which is exactly the audience.
_STALE_AFTER_DAYS = 7

UPGRADE_COMMAND = "pip install --upgrade agentx-security-sdk"

# The MCP door's form. `pip install --upgrade agentx-security-sdk` is wrong there twice: it
# names a package that reader did not install (they installed agentx-mcp), and on the two
# doors /docs actually documents it does NOTHING -- uvx builds a fresh ephemeral env per run
# and pipx keeps its own venv, so neither one reads the user's global pip environment. The
# command succeeds, the version does not move, and nothing on screen says so. `@latest` is
# what makes uvx re-resolve instead of serving its cache.
#
# BOTH doors named, because the first cut of this line said `uvx agentx-mcp@latest --version`
# and repeated the original sin one door over: that PRINTS a version, it does not upgrade
# anything, and a pipx user who ran it would have seen a NEWER number reported while their
# proxy kept launching the old build. Exactly the "it succeeded and changed nothing" failure
# this constant exists to remove. (Code review of #288.)
#
# NOT `uvx agentx-mcp@latest` either, which the second cut said. Run bare in a terminal it
# reaches `if not argv` in mcp_proxy.main(), DUMPS THE USAGE TEXT AND EXITS 2 -- so the one
# instruction we hand a user in an upgrade notice looks like it failed. Verified by running
# it. And it would not have upgraded them anyway: their mcp.json launches `uvx agentx-mcp`
# UNPINNED, so warming uv's cache for the pinned requirement `agentx-mcp@latest` leaves the
# entry the host actually resolves untouched. `uv cache clean agentx-mcp` drops that entry,
# exits 0, and makes the next host launch re-resolve -- the action that actually moves the
# version on this door. (Code review of #288, second pass.)
MCP_UPGRADE_COMMAND = "uv cache clean agentx-mcp  (pipx: pipx upgrade agentx-mcp)"


def build_age_days(released=None, today=None):
    """Days since this build was cut, from the ``__released__`` constant. None when the
    constant is missing or unparseable, so a bad constant produces NO notice rather than
    a guessed age. Both args injectable for tests. Never raises."""
    try:
        if released is None:
            import agentx_sdk
            released = agentx_sdk.__released__
        if isinstance(today, datetime):     # a datetime would poison the subtraction
            today = today.date()
        today = today or date.today()
        return max(0, (today - date.fromisoformat(str(released))).days)
    except Exception:
        return None


def format_staleness_line(age_days, version):
    """The canonical staleness phrase shown by BOTH session-end surfaces (the decorator
    summary and the agentx-mcp report), so the wording cannot drift across the two
    integration paths (the same anti-drift discipline as format_protection_line). Each
    surface adds only its own prefix, stream, and the shared UPGRADE_COMMAND."""
    return ("this build is %d days old (%s) and newer releases may carry security fixes"
            % (age_days, version))


def staleness_notice(released=None, today=None):
    """The one-line upgrade notice when this build is older than _STALE_AFTER_DAYS, else
    None. Excluded from automation/CI (a nag inside someone's test matrix is noise, the
    same rule as the streak and the nudge). Sends and tracks NOTHING. Never raises."""
    try:
        if is_automation_context():
            return None
        age = build_age_days(released=released, today=today)
        if age is None or age < _STALE_AFTER_DAYS:
            return None
        import agentx_sdk
        return format_staleness_line(age, agentx_sdk.__version__)
    except Exception:
        return None


def on_session_end(session_stats):
    """Single atexit entry point for all telemetry I/O — called by the SDK session
    summary. Owns its own output. Never raises.

    Fires on EVERY session the SDK ran (including a first run that wrapped nothing),
    not just sessions with a block — that "the SDK executed here" heartbeat is the
    download→ran→activated denominator we were otherwise blind to. The daily debounce
    in maybe_send caps it at one pulse per install per day.

      * on (default, or AGENTX_TELEMETRY=on) -> send the pulse; a default-on install
        prints the one-time transparency notice on its FIRST run, before the first
        pulse leaves, regardless of whether that run had any activity.
      * opted out (AGENTX_TELEMETRY=off, or a prior declined prompt) -> nothing, but
        record the install's first block so a later opt-in isn't misattributed.
    """
    try:
        # Load the consent/bookkeeping state ONCE and thread it through every
        # helper, so a session exit reads pulse.json a single time (the helpers
        # mutate + persist this shared dict) instead of re-opening it 3-5×.
        state = _load_state()
        if telemetry_enabled(state):
            # Disclosure-before-send: a default-on install is told what is shared
            # (and how to turn it off) once, on the first run — before the first
            # pulse leaves, whether or not that run had activity. An explicit
            # opt-in already knows, so it skips the notice.
            if _is_default_on(state) and not state.get("notice_shown", False):
                _show_notice(state, _integration(session_stats))
            maybe_send(session_stats, block=True, state=state)
            return

        # Opted out: record the install's first block so a later opt-in isn't
        # misattributed (the real first block predates the opt-in).
        _note_first_block(session_stats, state)
    except Exception:
        pass


# Integration surface that emitted the pulse — a closed 3-value enum (same privacy
# class as mode / block_category): the @agentx_protect decorator (the in-process
# path, default), the agentx-mcp stdio proxy, or the Claude Code hook (`agentx hook`,
# one pulse per Claude Code session). Names HOW the install integrates,
# never identity. KEEP IN SYNC with the JS mirror in ui/app/api/pulse/route.ts.
#
# The receiver accepts a THIRD value this module never emits: "ts", sent by the TypeScript
# SDK (ts-sdk/src/pulse.ts), which builds the same payload from its own runtime. So
# the route's set is a superset of this one, on purpose, and
# sdk_tests/test_ts_sdk_matches_python.py pins both directions: the TS field list equals
# _ALLOWED_KEYS / _ALLOWED_SESSION_KEYS below, and the route accepts every emitter.
_INTEGRATION_VOCAB = frozenset({"decorator", "mcp", "hook"})


def _integration(session_stats):
    """Coarse integration surface for the funnel split. Defaults to "decorator" —
    the decorator path never sets it; the agentx-mcp proxy sets
    ``session_stats["integration"] = "mcp"`` on the dict it hands to on_session_end.
    Off-vocab is normalized to "decorator" (fail-safe — never emit free text). So
    "decorator" means "in-process, non-proxy": accurate today because every in-process
    pulse flows through the decorator's atexit; a future non-decorator in-process caller
    would bucket here too."""
    v = session_stats.get("integration")
    return v if v in _INTEGRATION_VOCAB else "decorator"


_POSTURE_VOCAB = frozenset({"audit", "enforce"})


def _posture(session_stats):
    """The posture the door resolved for this session, or None. Off-vocab -> None, so a
    stray value can never ride the wire as text. Each door stamps `session_stats["posture"]`
    from the ONE resolver (`decorators._resolve_enforcement`) right before ending the session;
    this reads it and takes no view of its own on how a posture is decided."""
    v = session_stats.get("posture")
    return v if isinstance(v, str) and v in _POSTURE_VOCAB else None


def _rules_adopted():
    """How many rules this install has adopted, or None if the store could not be read.

    None, not 0, on a failed read: a zero has to mean "none adopted", and a store we could
    not open would otherwise report exactly that. A count only -- the rule names, and the
    tool names inside them, stay on the developer's disk."""
    try:
        # NOT `adopted_rule_count`, which reads a damaged file as 0 -- the exact zero this
        # function's contract says must never ride the wire. The `_or_none` twin exists for
        # this caller: a rules file that exists and cannot be read comes back None.
        from .rules import adopted_rule_count_or_none
        return adopted_rule_count_or_none()
    except Exception:
        return None


def _count_or_none(v):
    """A non-negative int, or None. A bool is not a count."""
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def build_payload(session_stats, state, first_block_ever=None):
    """Assemble the abstract pulse. WHITELIST ONLY — reads counters, never content.

    ``session_stats`` is the SDK's live ``_session_stats`` dict; it also carries
    sets like ``challenged_traces`` and a ``consecutive_strikes`` map — none of
    which are read here. Only the integer counters cross the wire.

    ``first_block_ever`` may be passed by the caller (which decides it before
    flipping ``first_block_recorded``); when omitted it is derived from state.
    """
    had_block = _had_block(session_stats)
    if first_block_ever is None:
        first_block_ever = had_block and not state.get("first_block_recorded", False)
    return {
        "install_id": state.get("install_id"),
        "sdk_version": _sdk_version(),
        "python": "%d.%d" % (sys.version_info[0], sys.version_info[1]),
        "os": (platform.system() or "unknown").lower(),
        "first_seen": state.get("first_seen"),
        "ts": datetime.now(timezone.utc).isoformat(),
        # Coarse funnel-stage signals (no identity): which data-plane mode this
        # install runs in, and whether it actually reached a gateway this session
        # (SDK-only Layer-0 vs SDK + gateway). Together they make the
        # SDK -> +gateway -> cloud adoption funnel visible per install_id.
        "mode": _mode(),
        "gateway_present": bool(session_stats.get("gateway_reached", False)),
        # Reasoning tier (keyless Shield vs Recover): the gateway advertised the
        # judge as active on at least one verdict this session. A capability signal,
        # not identity — same privacy class as mode / gateway_present.
        "reasoning_enabled": session_stats.get("reasoning_enabled"),
        # Contribute funnel leg: has this install ever POSTed an abstract corpus
        # contribution (set by `agentx push`/`sync` into pulse.json — install-local,
        # abstract, not identity). Completes install -> activated -> gateway ->
        # Recover -> contribute. Read from persistent state, not session_stats,
        # because the contribution happens in the CLI, a different process.
        "contributed": bool(state.get("contributed", False)),
        # Coarse failure CLASS of a block this session (DESTRUCTIVE_ACTION / SSRF /
        # secrets / PII) — "what KIND of action got blocked", a closed-vocab enum in
        # the same privacy class as os / mode. NEVER the tool/function name, payload,
        # args, or CoT. None = no categorized block (e.g. a keyless install whose only
        # block was an off-vocab policy, or no block at all). Set SDK-side from the
        # matched policy so it works keyless. See decorators._BLOCK_CATEGORY_VOCAB.
        "block_category": session_stats.get("block_category"),
        # Integration surface (decorator | mcp) — lets the funnel split in-process
        # decorator adoption from the agentx-mcp proxy with a GROUP BY. Coarse
        # closed-vocab, no identity. A pre-integration-field SDK omits it, so the
        # receiver maps absent -> NULL = "pre-signal".
        "integration": _integration(session_stats),
        # Watching or blocking, for every install and not only the ones with a
        # catch. Closed vocab, validated above; the door stamps it from the one resolver.
        "posture": _posture(session_stats),
        # Adopted-rule count from the policy store. Cross-process like `contributed`
        # (adoption happens in the CLI), but read from the store rather than persisted state
        # because the store IS the fact. None = could not read, never 0 for that.
        "rules_adopted": _rules_adopted(),
        # Team rules, read by the hook from the project when it sends (the pulse goes at most
        # once a day, so a per-session count would lose the other sessions). Only the hook
        # checks team rules; every other door sends null, which reads "not this door", never
        # "none written". None from the hook = a file it could not read.
        "team_rules": _count_or_none(session_stats.get("team_rules")),
        "team_rule_matches_7d": _count_or_none(session_stats.get("team_rule_matches_7d")),
        "session": {
            "tools_monitored": int(session_stats.get("total_calls", 0)),
            "intercepts": int(session_stats.get("intercepts", 0)),
            "critical_blocks": int(session_stats.get("critical_blocks", 0)),
            "human_escalations": int(session_stats.get("human_escalations", 0)),
            "self_corrections": int(session_stats.get("self_corrections", 0)),
            # AUDIT posture: catches that WOULD have blocked but were recorded-and-let-
            # through (AGENTX_POSTURE=audit). A DISTINCT coarse count from intercepts
            # so the funnel sees a new honest activation state: would_blocks>0 with
            # had_block False = an install EVALUATING (running audit), not yet enforcing.
            # Never identity/payload, same privacy class as the other counts.
            "would_blocks": int(session_stats.get("would_blocks", 0)),
            "had_block": had_block,
            "first_block_ever": first_block_ever,
            # P-107. bool() rather than pass-through: this is a genuine two-state fact (a
            # non-demo block either happened this session or it did not), unlike the
            # tri-state capability flags where None means "never advertised". A missing key
            # means False, which UNDERSTATES adoption -- the safe direction for the number
            # we would quote as evidence somebody real reached us.
            "own_agent_block": bool(session_stats.get("own_agent_block", False)),
            # Two-state like own_agent_block: the demo either ran in this process or it
            # did not. A missing key reads False, so an older session dict is never
            # mistaken for a demo.
            "demo_session": bool(session_stats.get("demo_session", False)),
            # SHIELD FAIL-OPENS: tool calls the Local Shield could not screen because it
            # THREW and fell through, so the call ran unscreened. A shield BUG, not a
            # policy decision, and on the keyless tier an enforcement BYPASS (nothing sits
            # behind the fall-through). Instances 1 and 2 of this class were found by luck
            # on an EOD pass; this counter is how instance 3 finds US.
            #
            # A COARSE INT AND NOTHING ELSE. The exception text is deliberately NOT sent:
            # a traceback can carry a file path, an argument, or a fragment of the user's
            # data, and this allowlist exists precisely to keep that off the wire.
            "shield_failopens": int(session_stats.get("shield_failopens", 0)),
            # P-92 THE AUDIT RUNG. `pip install` -> `agentx demo` -> audit is the ladder, and
            # until now the funnel went blind at the third step: every other counter here
            # requires something to have been CAUGHT, so an install that wired us in and ran
            # a well-behaved agent was indistinguishable from a download that never ran. That
            # is the exact population the rung exists for. audit_calls > 0 with would_blocks
            # 0 is the state we could not previously see: EVALUATING and nothing to catch.
            #
            # audit_tools is the shape of the run, not just its size -- one tool called 500
            # times and 12 tools called once are different installs and the same audit_calls.
            # Both are counts; the NAMES stay on the user's disk.
            "audit_calls": int(session_stats.get("audit_calls", 0)),
            "audit_tools": int(session_stats.get("audit_tools", 0)),
            # Calls that were the shape of an adopted rule. Its own count, never a
            # would-block: recorded in every posture, blocks nothing, excludes our demo.
            "rule_matches": int(session_stats.get("rule_matches", 0)),
        },
        # CROSS-PROCESS, so it rides top-level off the persisted state rather than the
        # session: the agent run that records the inventory and the `agentx audit` that reads
        # it are two different processes, and the conversion we care about is whether the
        # human ever looked. Same shape as `contributed`.
        "ran_audit_report": bool(state.get("ran_audit_report")),
    }


def _post(endpoint, payload):
    """Fire the pulse. Swallows every error — telemetry must never break a run."""
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            endpoint,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "User-Agent": "agentx-sdk-pulse/%s" % payload.get("sdk_version", "?"),
            },
        )
        urllib.request.urlopen(req, timeout=_TIMEOUT).close()
    except Exception:
        pass


def maybe_send(session_stats, block=False, state=None):
    """Send one pulse if (and only if) telemetry is on and we are outside the 24h
    debounce window. There is intentionally NO activity gate: an idle run (the SDK
    imported and exited without a block) still heartbeats, because "this install ran
    today" is the activation/retention signal we need — the session counts (which may
    all be 0) ride along in the payload. Returns the dispatched payload (for tests)
    or ``None`` when nothing was sent. ``state`` may be passed to reuse a dict the
    caller already loaded. Never raises.
    """
    try:
        if state is None:
            state = _load_state()
        if not telemetry_enabled(state):
            return None

        _ensure_identity(state)
        now = time.time()

        first_block_ever = _had_block(session_stats) and not state.get("first_block_recorded", False)
        last = state.get("last_pulse", 0) or 0
        debounced = (now - last) < _DEBOUNCE_SECONDS

        # Honor the once-per-day debounce, with ONE exception: the install's first-ever
        # block (the activation 'aha') always sends, even within the window. Since the
        # activity gate was dropped, an idle heartbeat earlier the same day can consume
        # the window; without this exception the first block is debounced and
        # first_block_ever=True is recorded locally but NEVER transmitted, silently
        # under-counting the exact funnel stage this pulse exists to measure. A normal
        # (non-first) block stays debounced, so this adds at most one extra pulse per
        # install lifetime.
        if debounced and not first_block_ever:
            _save_state(state)  # persist identity even when we skip
            return None

        # Flip the once-ever flag only now that we are actually sending it, so a
        # debounced first-block session can't consume the flag without transmitting it.
        if first_block_ever:
            state["first_block_recorded"] = True

        payload = build_payload(session_stats, state, first_block_ever=first_block_ever)

        # Persist BEFORE dispatch so a crash mid-send can't double-count tomorrow.
        state["last_pulse"] = now
        _save_state(state)

        endpoint = _endpoint()
        try:
            t = threading.Thread(target=_post, args=(endpoint, payload), daemon=True)
            t.start()
            if block:
                # atexit: a daemon thread is killed at interpreter exit, so this brief,
                # bounded join is what actually lets the pulse deliver. Capped at
                # _TIMEOUT (1.0s) once per 24h — not the prior ~2.0s.
                t.join(timeout=_TIMEOUT)
        except RuntimeError:
            # Python 3.12+ refuses to start a NEW thread once interpreter shutdown has
            # begun — which is EXACTLY when on_session_end fires (atexit). Before this
            # guard the RuntimeError was swallowed by the outer except and the default-on
            # pulse silently never sent on 3.12+ (every unit test calls maybe_send
            # directly, never through a real exit, so the suite stayed green). _post is
            # itself bounded by urlopen(timeout=_TIMEOUT) and never raises, so fall back
            # to a direct synchronous send: behaviour-equivalent to the join we were
            # already blocking on, and safe to run during shutdown.
            _post(endpoint, payload)
        return payload
    except Exception:
        return None
