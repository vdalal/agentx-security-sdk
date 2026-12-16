"""Run at the start of every Python process `agentx run` starts: `agentx run` puts this folder first
on PYTHONPATH, and Python imports `sitecustomize` at start-up (`python -I` and `python -S` skip it).
It arms `agentx_sdk.instrument()` and then runs the app's own `sitecustomize`, if it has one.

Each Python speaks only for itself, names its own path, and says whether it checks once (a
failure to start is said every time it happens): no line describes
another Python, since a command can start several (a launcher such as `poetry run`, the app, an
MCP server from another environment) and none of them knows which is the app.
AGENTX_RUN_SAID holds the paths of the Pythons that have spoken."""
import os
import sys


def _first_time_here():
    """True the first time a Python at this path starts under this command, and marks it."""
    said = [p for p in os.environ.get("AGENTX_RUN_SAID", "").split(os.pathsep) if p]
    me = os.path.normcase(os.path.abspath(sys.executable or "python"))
    if me in said:
        return False
    os.environ["AGENTX_RUN_SAID"] = os.pathsep.join(said + [me])
    return True


def _say(text):
    try:
        sys.stderr.write(text + "\n")
    except Exception:
        pass


def _agentx_start():
    here = os.path.dirname(os.path.abspath(__file__))
    first = _first_time_here()
    try:
        import agentx_sdk.instrumentation as instrumentation
        from agentx_sdk.instrumentation import instrument
        instrumentation.started_by_run = True
    except Exception:
        if first:
            _say("agentx run: this Python (%s) cannot import agentx_sdk, so the tool calls it "
                 "makes are not checked or recorded. Install it for this Python: \"%s\" -m pip "
                 "install agentx-security-sdk" % (sys.executable, sys.executable))
    else:
        try:
            # Registered before the app runs, so it is said last, after the session summary.
            import atexit
            atexit.register(instrumentation.say_if_nothing_seen)
        except Exception:
            pass
        try:
            instrument(quiet=not first)
        except Exception as exc:
            # Said every time, never gated on `first`: a failure after this Python's success line
            # must still be said, and a repeated line is the lesser harm.
            _say("agentx run: AgentX could not start in this Python (%s): %s. Its tool calls "
                 "are not checked." % (sys.executable, exc))
    _run_the_apps_own(here)


def _run_the_apps_own(here):
    """The `sitecustomize` this one shadows, found on the rest of the path and run in its place."""
    try:
        import importlib.machinery
        import importlib.util
        rest = [p for p in sys.path if os.path.abspath(p or os.curdir) != here]
        spec = importlib.machinery.PathFinder.find_spec("sitecustomize", rest)
        if spec is None or spec.loader is None:
            return
        module = importlib.util.module_from_spec(spec)
        sys.modules["sitecustomize"] = module
        spec.loader.exec_module(module)
    except Exception as exc:
        _say("agentx run: the app's own sitecustomize raised %s: %s" % (type(exc).__name__, exc))


_agentx_start()
