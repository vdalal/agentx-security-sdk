"""The request and the reply of an OpenAI Agents SDK run, recorded with no code change.

Under `agentx run` or `agentx_sdk.instrument()`, `agents.Runner.run` and `Runner.run_sync` open a turn
(`runs._begin`) when they start and record the reply (`runs._end_with_reply`) when they end, so the MCP tool calls
the run makes are grouped as one turn, and `agentx audit` and `agentx match` can show the request and
what the agent answered.

What is kept: the turn always (its id groups the calls). The request's and the reply's TEXT only with
AGENTX_KEEP_ARG_VALUES=1, like argument values, since they hold what the person and the agent said; without
it the turn is kept with no text. Nothing is sent anywhere.

Left as it is: an app that already opened a turn itself (`agentx_sdk.turn()`), whose own turn wins;
`Runner.run_streamed` (its reply arrives as a stream after the call returns, so it is not recorded here);
a run that raises (the turn ends with no reply, since none was given).
"""
import functools
import inspect


def _text_of(value):
    """A run's input or output as text: a string as it is, a list of messages as their text parts."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            content = item.get("content") if isinstance(item, dict) else getattr(item, "content", None)
            if isinstance(content, str):
                parts.append(content)
            elif isinstance(content, (list, tuple)):
                parts.extend(str(c.get("text")) for c in content if isinstance(c, dict) and c.get("text"))
        return "\n".join(parts)
    return str(value)


def _role_of(item):
    return item.get("role") if isinstance(item, dict) else getattr(item, "role", None)


def _request_of(given):
    """The request a run was asked: a string as it is; for a list (the SDK's multi-turn input,
    `result.to_input_list() + [{"role": "user", ...}]`), only the trailing user message(s), never
    the conversation before them. Joining every item kept the agent's own earlier answers as the
    "request", and the 4,000-character cut in `runs` then kept the OLDEST text and lost the new
    request (code review). A list with no role on its last item is kept whole, as before."""
    if isinstance(given, (list, tuple)) and given and _role_of(given[-1]) is not None:
        tail = []
        for item in reversed(given):
            if _role_of(item) != "user":
                break
            tail.append(item)
        return _text_of(list(reversed(tail)))
    return _text_of(given)


def _model_of(agent):
    model = getattr(agent, "model", None)
    if isinstance(model, str):
        return model
    name = getattr(model, "model", None) or getattr(model, "name", None)
    return name if isinstance(name, str) else None


def _starting(args, kwargs):
    """(agent, input) from Runner.run's arguments: (starting_agent, input, ...), with any bound
    first argument (the class, for a classmethod) already dropped by the caller."""
    agent = kwargs.get("starting_agent", args[0] if args else None)
    given = kwargs.get("input", args[1] if len(args) > 1 else None)
    return agent, given


def _open(args, kwargs, skip=0):
    """Start a turn for this run, unless the app is already inside one of its own. Returns True when
    this run opened it (and so must close it). `skip` drops the leading `cls` a classmethod's
    underlying function receives, so the agent is never read as the input."""
    from . import runs
    if runs._task_var.get():
        return False
    agent, given = _starting(args[skip:], kwargs)
    runs._begin(_request_of(given) if runs.keeping_values() else "", model=_model_of(agent))
    return True


def _close(result, opened, error=None):
    from . import runs
    if not opened:
        return
    if result is None:
        # It raised: the turn ends with no reply, and the run file says it ended on an error, by
        # the error's type only, as `agentx_sdk.turn()` does, so `agentx audit` says so rather
        # than "no turn.reply() for it".
        current = runs._task_var.get()
        if error is not None and current:
            runs._write_end(current, error)
        runs._task_var.set(None)
        return
    out = getattr(result, "final_output", None)
    runs._end_with_reply(_text_of(out) if runs.keeping_values() else "")


def _wrap_async(fn, skip=0):
    @functools.wraps(fn)
    async def run(*args, **kwargs):
        opened = _open(args, kwargs, skip)
        try:
            result = await fn(*args, **kwargs)
        except BaseException as err:
            _close(None, opened, type(err))
            raise
        _close(result, opened)
        return result
    run._agentx_wrapped = True
    # One run, one session (framework_tools.scope_async): its tool calls are linked to each other
    # and to no other run's.
    from .framework_tools import scope_async
    return scope_async(run)


def _wrap_sync(fn, skip=0):
    @functools.wraps(fn)
    def run(*args, **kwargs):
        opened = _open(args, kwargs, skip)
        try:
            result = fn(*args, **kwargs)
        except BaseException as err:
            _close(None, opened, type(err))
            raise
        _close(result, opened)
        return result
    run._agentx_wrapped = True
    from .framework_tools import scope_sync
    return scope_sync(run)


def patch_runner_module(mod):
    """Wrap `Runner.run` and `Runner.run_sync` in the module that defines them (`agents.run`)."""
    runner = getattr(mod, "Runner", None)
    if runner is None:
        raise AttributeError("no Runner in %s" % mod.__name__)
    # All or nothing: both are looked up before either is wrapped. Wrapping `run` and then
    # finding no `run_sync` left async runs grouped under a warning saying no run's request
    # and reply were recorded (scoped review).
    found = []
    for name, wrap in (("run", _wrap_async), ("run_sync", _wrap_sync)):
        raw = inspect.getattr_static(runner, name, None)
        if raw is None:
            raise AttributeError("Runner has no %s" % name)
        found.append((name, wrap, raw))
    for name, wrap, raw in found:
        fn = raw.__func__ if isinstance(raw, (classmethod, staticmethod)) else raw
        if getattr(fn, "_agentx_wrapped", False):
            continue
        wrapped = wrap(fn, 1 if isinstance(raw, classmethod) else 0)
        setattr(runner, name, classmethod(wrapped) if isinstance(raw, classmethod)
                else staticmethod(wrapped) if isinstance(raw, staticmethod) else wrapped)
    # `Runner.run_streamed` returns at once and runs in a task it starts: that task is given the
    # run's own session, so its calls are one run's (no turn is opened: its reply arrives later).
    raw = inspect.getattr_static(runner, "run_streamed", None)
    if raw is not None:
        fn = raw.__func__ if isinstance(raw, (classmethod, staticmethod)) else raw
        if not getattr(fn, "__agentx_patched__", False):
            from .framework_tools import scope_sync
            scoped = scope_sync(fn)
            setattr(runner, "run_streamed", classmethod(scoped) if isinstance(raw, classmethod)
                    else staticmethod(scoped) if isinstance(raw, staticmethod) else scoped)


_SAID = []


def patch_runner_module_or_say(mod):
    """`patch_runner_module`, for the import hook: a failure is said in its own words and never
    raised. This patch only groups a run's calls into one turn; the MCP client patch is what checks
    and records them, so the import hook's shared warning ("its calls ... are not checked or
    recorded") would tell the reader protection is off when it is on (code review)."""
    import sys
    try:
        patch_runner_module(mod)
    except Exception as exc:
        if _SAID:
            return
        _SAID.append(True)
        try:
            print("⚠️  [AgentX] Could not group this app's OpenAI Agents SDK runs into turns "
                  "(%s: %s). This does not change how its MCP tool calls are checked; "
                  "the run's request and reply are not recorded."
                  % (type(exc).__name__, exc),
                  file=sys.stderr)
        except Exception:
            pass
