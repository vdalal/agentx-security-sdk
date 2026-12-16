"""`agentx_sdk.instrument()`: check and record an agent's tool calls with no decorator in its code.

    import agentx_sdk
    agentx_sdk.instrument()        # or: import agentx_sdk.auto, or: agentx run python app.py

The targets: "mcp", every MCP client session (`mcp.client.session.ClientSession`), for any framework
that calls tools through the MCP Python client (`mcp_client.py` says what that sees and what it
cannot); and the tools defined in the agent's own code, "langchain" (LangChain and LangGraph),
"openai_agents" (the OpenAI Agents SDK's function tools) and "crewai" (`framework_tools.py`).
Nothing is imported here: each module is patched when the app imports it, so an app pays nothing and
loads nothing more for a framework it does not use.

A patch that cannot apply (a changed function, an unknown version) never stops the app: it says so
loudly on stderr, records a "not instrumented" row in the ledger (`db.record_instrumentation`), and
leaves that module as it was.
"""
import importlib.abc
import importlib.machinery
import sys
import threading

TARGETS = ("mcp", "langchain", "openai_agents", "crewai")

# True when `agentx run`'s start-up file armed this process, so advice that names the reader's start
# command says `agentx run python ...` (decorators.posture_command_lines).
started_by_run = False

_lock = threading.Lock()
_hooks = {}            # module name -> [(target, patch function)]
_armed = set()
_busy = set()
_said = set()


def _patches():
    from . import mcp_client as m
    from . import agents_runner as r
    from . import framework_tools as f
    return {
        "langchain": [("langchain_core.tools.base", f.patch_langchain_module),
                      # a LangGraph run is one session (framework_tools.scope_iter)
                      ("langgraph.pregel.main", f.patch_langgraph_module)],
        "openai_agents": [("agents.tool", f.patch_agents_tool_module),
                          ("agents.run_internal.tool_execution", f.patch_agents_execution_module)],
        "crewai": [("crewai.tools.structured_tool", f.patch_crewai_module),
                   ("crewai.crew", f.patch_crew_module),
                   ("crewai.agent.core", f.patch_crew_agent_module),
                   ("crewai.flow.flow", f.patch_flow_module),
                   ("crewai.task", f.patch_task_module)],
        "mcp": [
            ("mcp.client.session", m.patch_session_module),
            ("mcp.client.stdio", lambda mod: m.patch_transport_module(
                mod, ("stdio_client",), m._stdio_label)),
            ("mcp.client.sse", lambda mod: m.patch_transport_module(
                mod, ("sse_client",), m._url_label)),
            ("mcp.client.streamable_http", lambda mod: m.patch_transport_module(
                mod, ("streamablehttp_client", "streamable_http_client"), m._url_label)),
            ("agents.mcp.server", m.patch_agents_module),
            # the request and the reply of an OpenAI Agents SDK run, as one turn (agents_runner.py).
            # Through its own failure path: this patch only groups a run's calls into a turn, so the
            # shared "its calls are not checked or recorded" warning would be false (the MCP patch
            # above still checks them).
            ("agents.run", r.patch_runner_module_or_say),
        ],
    }


def _not_instrumented(target, module_name, exc):
    key = (target, module_name)
    if key in _said:
        return
    _said.add(key)
    try:
        print("⚠️  [AgentX] Could not instrument %s (%s: %s). The app runs as it would without "
              "AgentX: its calls through it are not checked or recorded." %
              (module_name, type(exc).__name__, exc), file=sys.stderr)
    except Exception:
        pass
    try:
        from . import db
        db.record_instrumentation("not_instrumented", module_name, target,
                                  detail="%s: %s" % (type(exc).__name__, exc))
    except Exception:
        pass


def _apply(module_name, module):
    for target, patch in _hooks.get(module_name, ()):
        try:
            patch(module)
        except Exception as exc:
            _not_instrumented(target, module_name, exc)


class _PatchingLoader(importlib.abc.Loader):
    """The module's own loader, then its patch. Everything else is the loader's own."""

    def __init__(self, loader, name):
        self._loader = loader
        self._name = name

    def create_module(self, spec):
        return self._loader.create_module(spec)

    def exec_module(self, module):
        self._loader.exec_module(module)
        _apply(self._name, module)

    def __getattr__(self, attr):
        return getattr(self._loader, attr)


class _Finder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname not in _hooks or fullname in _busy:
            return None
        _busy.add(fullname)
        try:
            spec = None
            for finder in sys.meta_path:
                if finder is self or not hasattr(finder, "find_spec"):
                    continue
                spec = finder.find_spec(fullname, path, target)
                if spec is not None:
                    break
        finally:
            _busy.discard(fullname)
        if spec is None or spec.loader is None or not hasattr(spec.loader, "exec_module"):
            return spec
        spec.loader = _PatchingLoader(spec.loader, fullname)
        return spec


_finder = _Finder()


def instrument(*targets, quiet=False):
    """Check and record the named targets' tool calls (default: all of `TARGETS`). Returns the
    targets armed. A module already imported is patched now; the rest when the app imports them.
    Calling it again does nothing more. Never raises for a target it knows; an unknown target is a
    ValueError, since a silent no-op would read as protection."""
    targets = targets or TARGETS
    unknown = [t for t in targets if t not in TARGETS]
    if unknown:
        raise ValueError("agentx_sdk.instrument(): no target named %s; the targets are %s" %
                         (", ".join(map(repr, unknown)), ", ".join(map(repr, TARGETS))))
    with _lock:
        fresh = [t for t in targets if t not in _armed]
        if not fresh:
            return sorted(_armed)
        try:
            table = _patches()
        except Exception as exc:
            for t in fresh:
                _not_instrumented(t, "agentx_sdk.mcp_client", exc)
            return sorted(_armed)
        for t in fresh:
            for module_name, patch in table[t]:
                _hooks.setdefault(module_name, []).append((t, patch))
            _armed.add(t)
        if _finder not in sys.meta_path:
            sys.meta_path.insert(0, _finder)
        for t in fresh:
            for module_name, patch in table[t]:
                module = sys.modules.get(module_name)
                if module is not None:
                    try:
                        patch(module)
                    except Exception as exc:
                        _not_instrumented(t, module_name, exc)
    if not quiet:
        _say_armed(fresh)
    return sorted(_armed)


# What each target covers, in the words every line about it uses (one list, one wording).
_KINDS = {"mcp": ["MCP"], "langchain": ["LangChain", "LangGraph"],
          "openai_agents": ["the OpenAI Agents SDK"], "crewai": ["CrewAI"]}


def kinds_phrase(targets=None):
    """'MCP, LangChain, LangGraph, the OpenAI Agents SDK and CrewAI' for the targets given
    (default: the ones armed)."""
    names = [n for t in TARGETS if t in (targets if targets is not None else _armed)
             for n in _KINDS[t]]
    if len(names) < 2:
        return "".join(names)
    return "%s and %s" % (", ".join(names[:-1]), names[-1])


def _say_armed(targets):
    which = kinds_phrase(targets)
    if not which:
        return
    # No posture here: this runs at start-up, before the app's own load_dotenv(), so a key or a
    # posture kept in .env is not visible yet. Each call reads the posture when it is made.
    # Under `agentx run` a command can start several Pythons, so the line names its own.
    said = ("the tool calls this Python makes through %s (%s)" % (which, sys.executable)
            if started_by_run else "this app's tool calls through %s" % which)
    try:
        print("[AgentX] Checking and recording %s." % said, file=sys.stderr)
    except Exception:
        pass


def instrumented():
    """The targets armed in this process."""
    return sorted(_armed)


def nothing_seen_line():
    """What `agentx run` says when its app's Python ends having checked no tool call, else None.
    A run that sees nothing used to end silently, which reads as "the agent made no call" when the
    agent's tools were of a kind AgentX does not see. Said only by the Python running the app's own
    script (not a launcher such as `poetry run`, whose script lives with its packages)."""
    import os
    # An app that crashed has said what went wrong; this line would bury it.
    if getattr(sys, "last_exc", None) is not None or getattr(sys, "last_value", None) is not None:
        return None
    decorators = sys.modules.get("agentx_sdk.decorators")
    try:
        if decorators is not None and decorators._session_stats.get("total_calls"):
            return None
    except Exception:
        return None
    # The script's path from argv: `__main__.__file__` is gone by the time this runs at exit.
    # `python -c` (argv[0] "-c") and an interactive Python have none, and say nothing.
    script = sys.argv[0] if sys.argv else ""
    if not script or script.startswith("-") or not os.path.isfile(script):
        return None
    where = os.path.normcase(os.path.abspath(script))
    folder = os.path.basename(os.path.dirname(where))
    if "site-packages" in where or folder in ("scripts", "bin"):
        return None
    return ("agentx run: this Python checked no tool call (%s), so nothing it did is on record. "
            "agentx run sees the tool calls made through %s; for any other tool, put "
            "@agentx_protect on it." % (sys.executable, kinds_phrase(TARGETS)))


def say_if_nothing_seen():
    line = nothing_seen_line()
    if line:
        try:
            print(line, file=sys.stderr)
        except Exception:
            pass
