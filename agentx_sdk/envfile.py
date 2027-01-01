"""Minimal, stdlib-only `.env` reader.

Lives in its own module so import-light callers (notably pulse.py, which runs at
atexit and must not drag in requests/numpy — the 0.3.1 import-safety lesson) can
read the project `.env` without importing cli.py and its heavy dependency graph.
cli.py re-exports load_env_file from here for backward compatibility.
"""
import contextvars
import os
import re


# 🔴 THE GATEWAY ADDRESS WHEN NOTHING NAMES ONE: `127.0.0.1`, NOT `localhost`. `localhost`
# resolves to `::1` as well, the gateway binds `0.0.0.0` (IPv4 only), and Windows waits on the
# IPv6 attempt before it tries IPv4: on Windows 11, against an IPv4-only server, about 2 s per
# request through `localhost` and a few milliseconds through `127.0.0.1`. One constant, read by
# every Python caller, so the default cannot be right at some sites and not others.
DEFAULT_GATEWAY_URL = "http://127.0.0.1:8000"


# 🔴 ONE SPELLING OF THE FALLBACK, SHARED BY THE READER AND BY ANYTHING THAT NAMES IT.
# `parent_env_dir` below has to tell a developer WHICH folder is being skipped, and the
# obvious ways to do that both go wrong: changing what `load_env_file` returns breaks a
# reader with three call sites in `cli.py` (which re-exports it for backward compatibility)
# plus its tests, and recomputing `os.path.join("..", ".env")` in the calling module puts a
# copy of this rule in a file that will not be edited the day the fallback moves. Keeping
# the constant here means the copy sits against the rule instead of across a module
# boundary; `test_parent_env_dir_agrees_with_the_reader` pins the two together.
_PARENT_ENV = os.path.join("..", ".env")


def load_env_file(include_parent=True):
    """Extract KEY=value bindings from ./.env, falling back to ../.env. Returns a
    dict (empty if no file). Best-effort; never raises.

    `include_parent=False` reads ./.env ONLY, and the default stays True because every
    existing caller is a CLI command a human typed in that tree. See `dotenv_overlay`
    for which settings are read which way, and why that is not one answer."""
    env_vars = {}
    target_path = ".env"

    # If .env is missing locally, check the parent directory.
    if not os.path.exists(target_path):
        if include_parent and os.path.exists(_PARENT_ENV):
            target_path = _PARENT_ENV
        else:
            return env_vars

    try:
        with open(target_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = _binding(line)
                env_vars[key] = val
    except Exception:
        pass
    return env_vars


def _binding(line):
    """(name, value) of one `NAME=value` line, read as a dotenv loader reads it for the app: an `export ` prefix is
    not part of the name, and a comment is not part of an unquoted value. Kept under the name `export AGENTX_API_KEY`,
    a project's own key was not seen, and a command sent the saved one instead."""
    name, value = line.lstrip("\ufeff").split("=", 1)
    name = re.sub(r"^export\s+", "", name.strip())
    if value.strip()[:1] not in ("'", '"'):
        # Before the strip: `K=  # note` is blank, and `K=#abc` is a value to python-dotenv (to Node it is blank).
        value = re.sub(r"\s+#.*$", "", value)
    else:
        value = value.strip()
        closed = re.match(r"""(["'])(.*?)\1\s*(#.*)?$""", value)
        value = closed.group(2) if closed else value
    return name, value.strip().strip('"').strip("'")


# THE `.env` OVERLAY, READ ONCE PER PROCESS. `load_env_file()` above opens a file on
# every call, which is fine for a CLI command and wrong for anything on the per-call
# path -- `cli.py` says so itself where it caches the health probe ("a load_env_file()
# read each time stalls an interactive..."). A process reads its `.env` once, which is
# also what every dotenv library does.
#
# `None` means "not read yet" and `{}` means "read, nothing there", so a missing file is
# cached too rather than re-stat'ed forever. Tests neutralise them by setting BOTH to `{}`
# -- the same seam `pulse._env_overlay` has always offered, and the reason that one is left
# in place rather than folded in here.
#
# 🔴 TWO OVERLAYS, BECAUSE "HOW FAR UP THE TREE DO WE LOOK" IS NOT ONE ANSWER, AND THE
# FIRST CUT OF THIS GOT IT BACKWARDS IN A WAY THAT WOULD HAVE COST SOMEONE THEIR OPT-OUT.
# The obvious split is CLI (permissive) versus library (strict), and it is wrong. What
# decides is WHAT THE SETTING DOES:
#
#   A DESTINATION for our data (AGENTX_GATEWAY_URL: where the query, the chain of thought
#   and the Authorization header are sent) is read from ./.env ONLY. A library runs inside
#   somebody else's process, and a stale file one directory up must not be able to retarget
#   an agent's payload. Nothing could do that before this branch; the permissive lookup is
#   the CLI's, and a library does not inherit the trust of a command a human typed.
#
#   AN OPT-OUT (AGENTX_TELEMETRY) is read up the tree, unchanged. Failing to SEE a refusal
#   sends data somebody declined, so the failure directions are opposite: for a destination
#   the risk is reading too much, for an opt-out it is reading too little. Narrowing this
#   one to ./.env would have quietly re-enabled telemetry for anyone who wrote their opt-out
#   at a repo root and runs their agent in a subdirectory.
_overlay = None          # ./.env only -- destinations
_overlay_tree = None     # ./.env, then ../.env -- opt-outs, and the CLI's own reads


def dotenv_overlay(include_parent=False):
    """The project `.env` as a dict, read at most once per process. Never raises.

    `include_parent` picks which of the two caches above; read the note there before
    changing a caller from one to the other, because the two failure directions are
    opposite."""
    global _overlay, _overlay_tree
    if include_parent:
        if _overlay_tree is None:
            try:
                _overlay_tree = load_env_file(include_parent=True) or {}
            except Exception:
                _overlay_tree = {}
        return _overlay_tree
    if _overlay is None:
        try:
            _overlay = load_env_file(include_parent=False) or {}
        except Exception:
            _overlay = {}
    return _overlay


def parent_env_dir():
    """The directory whose `.env` the RUNTIME deliberately does not read, or None.

    For the notice in `client.py`, which has to name the folder a developer should go and
    look at. It names the FOLDER and never the file's contents: the value being skipped is
    a gateway address, which can carry credentials, and the same reasoning already stopped
    `only_a_parent_sets`'s caller printing the URL.

    The answer is unambiguous wherever it is not None, which is why this can be a plain
    lookup rather than plumbing through the reader. `load_env_file` reads `./.env` OR
    `../.env` and never both, so a parent file is consulted only when the working directory
    has no `.env` at all -- exactly the state tested here. Never raises.

    🔴 IT RE-STATS THE DISK WHILE `only_a_parent_sets` ANSWERS FROM A PROCESS-LIFETIME CACHE,
    AND ONLY ONE STATE MAKES THEM DISAGREE. `dotenv_overlay` caches both lookups on first
    use; this function looks at the current working directory every time. A process that
    CHANGES DIRECTORY after the caches are warm -- an agent tool that chdirs, a test that
    does -- can therefore have the caller decide "a parent sets it" from the OLD cwd while
    this resolves against the NEW one, and the notice would then name a folder whose `.env`
    was never read. It is a notice rather than a verdict, and a wrong folder is worse than a
    vague one, so the caller falls back to "A .env one directory up" when this returns None.
    Pinned by `test_parent_env_dir_agrees_with_the_reader`, which drives a cwd change after
    the caches are warm -- the only state in which the two can differ."""
    try:
        if os.path.exists(".env") or not os.path.exists(_PARENT_ENV):
            return None
        return os.path.abspath("..")
    except Exception:
        return None


def only_a_parent_sets(key):
    """True when this setting is named by a `.env` the RUNTIME deliberately does not read.

    The two lookups can only disagree in one shape, and it is worth stating exactly because
    the shape is narrower than it sounds: `load_env_file` reads `./.env` OR `../.env`, never
    both, so a parent file is consulted only when the working directory has no `.env` at all.
    An agent two directories below the file sees neither and agrees with the CLI on the
    default; an agent beside the file sees it and agrees. One directory down is the whole
    window, and this returns True exactly there.

    🔴 THE PROCESS ENVIRONMENT IS ASKED FIRST, AND LEAVING IT OUT MADE THIS FIRE ON A HEALTHY
    INSTALL. `resolve_env` reads `os.environ` before either file, so an exported value means
    nothing is being ignored and the two doors agree. Comparing the overlays alone did not
    know that: with the variable exported -- which is the remedy the caller's own notice
    recommends -- it still returned True, so the notice said "calls go to X" and then advised
    the export that was already in place. Advice that cannot be followed to completion is
    worse than silence, and the line also printed a URL that can carry credentials for an
    install with nothing wrong with it.

    It answers a question ABOUT configuration and decides nothing: the caller chooses whether
    that is worth saying. Never raises."""
    try:
        exported = os.environ.get(key)
        if exported is not None and exported.strip():
            return False
        return key not in dotenv_overlay() and key in dotenv_overlay(include_parent=True)
    except Exception:
        return False


def resolve_env(key, default=None, overlay=None):
    """Resolve an `AGENTX_*` setting the way the CLI does: the process environment first,
    then the project `.env`, then `default`.

    🔴 ONE RULE, IN ONE PLACE, BECAUSE THE TWO DOORS DISAGREEING IS THE DEFECT. `cli.py`
    resolved `os.environ.get(...) or env.get(..., default)` inline at TWO sites (a first
    draft of this sentence said three, counting a third `load_env_file()` call that resolves
    `AGENTX_API_KEY`, which is a different variable) and the SDK runtime read `os.environ`
    alone, so a developer who put `AGENTX_GATEWAY_URL` in
    `.env` -- which is where `.env.example` shows it -- got `agentx status` reporting
    healthy against their gateway while every `@agentx_protect` call went to localhost,
    with nothing saying the two had looked in different places. Both of those sites
    now call this. `pulse._env` had already found the same disagreement for
    `AGENTX_TELEMETRY`; this is that rule hoisted, not a third copy of it.

    `overlay` is WHICH `.env` the caller trusts, and it is the caller's to pass because it
    is the one thing that legitimately differs (see the note above the two caches). The
    CLI passes its own already-loaded dict, which also keeps `cli.load_env_file`
    monkeypatchable -- a test patches that name for isolation, and reaching past it here
    would have disarmed the patch while leaving it looking effective.

    ⚠️ BLANK IS UNSET, AND THIS IS THE ONE PLACE IT IS STRICTER THAN THE LINE IT REPLACES.
    The CLI's `or` treats `""` as absent and a whitespace-only value as PRESENT, which
    would make `AGENTX_GATEWAY_URL="   "` the address of a gateway. Both are treated as
    unset here. `AGENTX_GATEWAY_URL=` with no value is ordinary in docker-compose and CI,
    and an earlier cut of this used `is not None`, which made the empty case resolve to
    localhost in the SDK and to the `.env` value in the CLI, which is the same split again,
    inside the function whose whole job is to end it.

    The process environment is still read at every call, so setting a variable after import
    keeps working. Only the file is cached.
    """
    val = os.environ.get(key)
    if val is not None and val.strip():
        return val
    if overlay is None:
        overlay = dotenv_overlay()
    val = overlay.get(key)
    if val is not None and str(val).strip():
        return val
    return default


def resolve_api_key(overlay=None, environ=None):
    """`AGENTX_API_KEY`, stripped, or None when it is unset or blank. Every SDK reader of the
    key asks this, so the posture and the Authorization header cannot disagree.

    Before this, the posture rule stripped the key and the client did not:
    `AGENTX_API_KEY="   "` (a `.env` line with a blank value, loaded by the app's own
    `load_dotenv`) printed WATCHING as a keyless install while every call sent
    `Authorization: Bearer    ` to the gateway and took the 401 path. The TypeScript door fixed
    the same split with one trimmed read (`resolveKey`).

    The process environment only, unless the caller passes the `.env` dict it already trusts
    (`overlay`), which is what the CLI does. The runtime does NOT read `.env` for the key, and
    this does not change that: a key in a file nobody exported must not flip a running agent
    to enforce.

    A key set by `use_key()` comes first. It is the call's own key, so the header, the posture,
    whether arguments are sent and the held-call wait all follow it with no other edit.

    `environ` asks about another environment instead: the one `agentx run` is about to start a command
    with. That mapping is then read in place of this process's, and a `use_key()` block is not asked: it
    does not reach a new process.
    """
    if environ is None:
        call_key = _CALL_KEY.get()
        if call_key:
            return call_key
        environ = os.environ
    val = (environ.get("AGENTX_API_KEY") or "").strip()
    if not val and overlay is not None:
        val = str(overlay.get("AGENTX_API_KEY") or "").strip()
    return val or None


# Admin keys. An admin key approves held calls and pushes lists and team rules. The gateway refuses it for checking
# calls; these name it when it turns up where an agent can read it.
ADMIN_KEY_PREFIX = "agentx_sk_a_"


# A key chosen per call, so one process can check, keep and hold calls for many customers, each
# under that customer's own key. The key is the only wall between two customers' records, so the
# four rules below are what keep it a wall:
#   1. No silent fallback. A blank key raises at once. Falling back to AGENTX_API_KEY would file a
#      customer's call under another key, or check it as keyless.
#   2. AGENTX_REQUIRE_CALL_KEY=1 makes a protected call outside any use_key() raise instead of using
#      the process key, so a missed wrapper is an error, not a misfiled call.
#   3. No admin keys: an admin key approves held calls, so an agent holding one could approve its own.
#   4. Threads. A ContextVar follows asyncio tasks, and the SDK's own executor copies the context,
#      but a raw threading.Thread starts with none. A partner's own thread needs
#      `contextvars.copy_context().run`; rule 2 catches one that lost its key.
_CALL_KEY = contextvars.ContextVar("agentx_call_key", default=None)

REQUIRE_CALL_KEY_ENV = "AGENTX_REQUIRE_CALL_KEY"

# What each open use_key() block must undo on exit, innermost last, kept per task (a ContextVar),
# so one use_key() object entered from two tasks at once undoes each task's own entry.
_USE_KEY_UNDO = contextvars.ContextVar("agentx_use_key_undo", default=())


class AgentXKeyError(Exception):
    """A key use_key() refuses, or a protected call with no key of its own while
    AGENTX_REQUIRE_CALL_KEY is set. Not a block: nothing was checked, and the call did not run."""


HOSTED_KEY_PREFIX = "agentx_sk_h_"
_HOSTED_KEY_RE = re.compile(r"agentx_sk_h_[0-9a-f]{64}")     # the shape the hosted gateway accepts


def _check_key_shape(value):
    """Refuse a key that cannot be a key, at the line that passed it, instead of a 401 at the first
    call deep inside the block. A self-hosted gateway takes any key string (AGENTX_API_KEYS), so
    only the hosted shape is checked exactly; every key must be one header-safe token. The message
    never repeats the key."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        raise AgentXKeyError(
            "use_key() was given a key wrapped in quotes. Pass the key alone: the quotes are "
            "probably from the file or setting it was read from.")
    if value.lower().startswith("bearer "):
        raise AgentXKeyError(
            "use_key() was given 'Bearer ' and a key. Pass the key alone: the SDK adds 'Bearer '.")
    if any(ch.isspace() or not (" " < ch <= "~") for ch in value):
        raise AgentXKeyError(
            "use_key() was given a key with a space, a line break or a character an HTTP header "
            "cannot carry. Check this customer's key was copied whole.")
    # Only a key that LOOKS hosted (the prefix, then hex alone) is held to the hosted shape: a
    # self-hosted gateway may list a key such as `agentx_sk_h_walk...` in AGENTX_API_KEYS, which is
    # not hex and is a whole key there (scoped review). Hex of the wrong length or case is a hosted
    # key copied short, long or upper-cased.
    rest = value[len(HOSTED_KEY_PREFIX):] if value.startswith(HOSTED_KEY_PREFIX) else None
    # ... or 64 characters with at most two that are not hex: one typed O for 0, a stray letter
    # (scoped review 3). A self-hosted key of that exact shape is not one anyone writes.
    damaged = bool(rest) and len(rest) == 64 and sum(c not in "0123456789abcdefABCDEF" for c in rest) <= 2
    if rest and (re.fullmatch(r"[0-9a-fA-F]+", rest) or damaged) and not _HOSTED_KEY_RE.fullmatch(value):
        raise AgentXKeyError(
            "use_key() was given a hosted key that is not whole: a hosted key is agentx_sk_h_ and "
            f"64 lower-case hex characters, and this one has {len(rest)} "
            + ("characters" if not re.fullmatch(r"[0-9a-fA-F]+", rest) else "hex characters")
            + " after agentx_sk_h_" + (", some of them not 0-9 or a-f" if not re.fullmatch(
                r"[0-9a-fA-F]+", rest) else "" if rest == rest.lower() else ", some of them upper-case") +
            ". Check this customer's key was copied whole.")


class use_key:
    """Check, keep and hold every protected call inside this block under `key`.

        with agentx_sdk.use_key(dealer.agentx_key):
            run_agent_for(dealer)

    The key holds in this task and anything it awaits. A thread you start yourself needs
    `contextvars.copy_context().run` to carry it. Use it for keys of one owner: the process's own
    note of the keys it holds reaches each of them.

    The key is checked when use_key() is called, not when the block is entered, so a blank, admin or
    malformed key raises at the line that passed it.

    Each block is its own run (trace): the first protected call inside starts one, and the run
    outside comes back on exit. Without that, one worker thread serving dealers in turn kept one
    run for all of them, so one dealer's blocked retries counted towards the next dealer's halt.

    One use_key() object may be entered from several tasks or threads at once: what each entry
    must undo is kept in that task's own context, never on the object."""

    def __init__(self, key):
        value = key.strip() if isinstance(key, str) else ""
        if not value:
            raise AgentXKeyError(
                "use_key() needs an AgentX key, and this one is blank: check that this customer's "
                "key is set. It does not fall back to the process's key (AGENTX_API_KEY), so a "
                "call is never filed under the wrong key.")
        if value.startswith(ADMIN_KEY_PREFIX):
            raise AgentXKeyError(
                "use_key() was given an admin key (agentx_sk_a_...). An admin key approves held "
                "calls, so an agent holding one could approve its own. Pass the customer's agent "
                "key (agentx_sk_h_...).")
        _check_key_shape(value)
        self._key = value

    def __enter__(self):
        # Imported here: decorators imports this module at its top.
        from .decorators import trace_id_var
        from .runs import _conversation_session, _conversation_var
        key_token = _CALL_KEY.set(self._key)
        # Inside turn(id=...): that conversation under this key, so it is still one session from one
        # message to the next. Anywhere else: a fresh session for this key's calls.
        conversation = _conversation_var.get()
        undo = (key_token, trace_id_var.set(_conversation_session(conversation) if conversation is not None else ""))
        _USE_KEY_UNDO.set(_USE_KEY_UNDO.get() + (undo,))
        return self

    def __exit__(self, *exc):
        from .decorators import trace_id_var
        stack = _USE_KEY_UNDO.get()
        key_token, trace_token = stack[-1]
        _USE_KEY_UNDO.set(stack[:-1])
        trace_id_var.reset(trace_token)
        _CALL_KEY.reset(key_token)
        return False

    def __repr__(self):
        # Never the key: a repr ends up in logs and tracebacks.
        return "use_key(<key>)"


def call_key_required():
    """AGENTX_REQUIRE_CALL_KEY is on (1, true, yes or on), from the process environment only: a
    project .env an agent can edit must not be able to turn the wall off. Read on each call."""
    return (os.environ.get(REQUIRE_CALL_KEY_ENV) or "").strip().lower() in ("1", "true", "yes", "on")


def check_call_key(tool_name):
    """Raise AgentXKeyError when AGENTX_REQUIRE_CALL_KEY is on and this protected call has no key of
    its own. Asked before the call is checked, recorded or run."""
    if call_key_required() and not _CALL_KEY.get():
        raise AgentXKeyError(
            f"{tool_name} did not run: AGENTX_REQUIRE_CALL_KEY is set and this call is outside "
            "any use_key(). Wrap the customer's work in `with agentx_sdk.use_key(key):`. Code run "
            "in another thread, a library's thread pool included, needs "
            "contextvars.copy_context().run to carry the key.")


def admin_key_within_agent_reach():
    """-> one sentence saying where an admin key sits in THIS process's reach, or None.

    Asked by the runtime (an agent's own process), so the process environment is what counts,
    plus the project `.env`, which any agent in the project can open. Never raises."""
    try:
        if (resolve_api_key() or "").startswith(ADMIN_KEY_PREFIX):
            return ("AGENTX_API_KEY in this agent's environment is an admin key. The gateway "
                    "refuses it for checking calls: give the agent its agent key.")
        if (os.environ.get("AGENTX_ADMIN_KEY") or "").strip():
            return ("AGENTX_ADMIN_KEY is set in this agent's environment, so the agent could "
                    "approve its own held calls. Set it only where you run agentx commands.")
        if str(dotenv_overlay(include_parent=True).get("AGENTX_ADMIN_KEY") or "").strip():
            return ("AGENTX_ADMIN_KEY is in this project's .env, where an agent can read it and "
                    "approve its own held calls. Move it out of the project.")
    except Exception:
        return None
    return None


def resolve_admin_key(overlay=None):
    """-> (key, refusal) for an agentx command that needs a person's key: approving held calls,
    pushing a list. AGENTX_ADMIN_KEY from the process environment ONLY. When it is in the
    project's `.env` instead (`overlay`), the key is None and `refusal` says why: an agent in the
    project can read that file, so using it would teach the habit that defeats the key."""
    val = (os.environ.get("AGENTX_ADMIN_KEY") or "").strip()
    if val:
        # The key goes only to an address the person chose: their shell's AGENTX_GATEWAY_URL, or
        # the default. An agent that can write .env could otherwise point the address at itself
        # and collect the admin key on the next `agentx holds` (review round 1).
        if (overlay is not None and not (os.environ.get("AGENTX_GATEWAY_URL") or "").strip()
                and str(overlay.get("AGENTX_GATEWAY_URL") or "").strip()):
            return None, ("Your gateway address comes from this project's .env, which an agent can "
                          "change, so the admin key was not sent. Set AGENTX_GATEWAY_URL in your "
                          "own shell as well.")
        return val, None
    if overlay is not None and str(overlay.get("AGENTX_ADMIN_KEY") or "").strip():
        return None, ("AGENTX_ADMIN_KEY is in this project's .env, where your agent can read it "
                      "and approve its own held calls, so it was not used. Remove it from .env and "
                      "set it in your own shell, where you run agentx commands.")
    return None, None
