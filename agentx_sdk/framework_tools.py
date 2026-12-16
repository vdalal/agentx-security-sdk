"""Tools defined in the agent's own code, checked and recorded with no decorator (row 43).

Under `agentx run python app.py` or `agentx_sdk.instrument()`, a tool call made through one of these
frameworks goes through the same check-and-record code as `@agentx_protect` on that tool, under the
tool's own name and arguments:

- LangChain and LangGraph: every tool (`@tool`, `StructuredTool`, `BaseTool` subclasses), at
  `BaseTool.run` and `BaseTool.arun`, which `invoke`, `ainvoke` and LangGraph's `ToolNode` all reach.
- The OpenAI Agents SDK: every function tool (`@function_tool`, `FunctionTool`), where the runner
  invokes it, so the tool object itself is left as the app made it.
- CrewAI: every tool an agent uses (`@tool`, `BaseTool` subclasses), at `CrewStructuredTool.invoke`
  and `ainvoke`, which CrewAI's agents call.

A stop comes back as the tool's output, in the words `@agentx_protect` uses, so the model reads it
and the run goes on (for LangChain with a tool call id, as an error `ToolMessage`). A call a team
rule holds waits for the person's answer, as a decorated tool does.

Not checked here, so never twice: a tool whose function already carries `@agentx_protect`, and a
framework tool that is an MCP tool (LangChain's MCP adapters, the Agents SDK's MCP servers), which
the MCP client patch checks (`mcp_client.py`). Never raises into the app: a check that cannot be made
says so once and the tool runs as it would without AgentX.
"""
import asyncio
import contextvars
import functools
import inspect
import json
import keyword
import sys
import threading
import uuid

_PATCHED = "__agentx_patched__"
PROTECTED_MARK = "__agentx_protected__"

# The call in flight: (run the real call, keep what it returned), for the function the check runs.
_call_var = contextvars.ContextVar("agentx_framework_call", default=None)
_protected = {}
_protected_lock = threading.Lock()
_said = set()


def _say_once(key, text):
    if key in _said:
        return
    _said.add(key)
    try:
        print(text, file=sys.stderr)
    except Exception:
        pass


def already_protected(fn):
    """True when `fn`, or anything it wraps, carries `@agentx_protect`."""
    seen = 0
    while fn is not None and seen < 20:
        if getattr(fn, PROTECTED_MARK, False):
            return True
        fn = getattr(fn, "__wrapped__", None) or getattr(fn, "func", None)
        seen += 1
    return False


def _parameters(names):
    """The argument names a tool declares, as keyword-only parameters, so the check reads each
    argument by its name, as it reads a decorated function's; None when there are none to use."""
    try:
        # A name Python reserves (`from`, `class`) cannot be a parameter: such a tool is read
        # through `**arguments` instead, never left unchecked.
        names = list(names)
        if any(not isinstance(n, str) or not n.isidentifier() or keyword.iskeyword(n)
               for n in names):
            return None
    except Exception:
        return None
    return tuple(names) or None


def _protected_for(agent_id, name, params, is_async):
    """The checked function for one tool, made once: the decorator's own code around a function
    that runs the call in flight (`_call_var`)."""
    key = (agent_id, name, params, is_async)
    with _protected_lock:
        fn = _protected.get(key)
        if fn is not None:
            return fn
        # The tool itself runs with no door of ours in force: a decorated helper it calls reads its
        # own `receipt_id` as the retry control, as it would anywhere else.
        if is_async:
            async def run(**arguments):
                from .decorators import door_var
                call, holder = _call_var.get()
                token = door_var.set(None)
                try:
                    raw, seen = await call()
                finally:
                    door_var.reset(token)
                holder["result"], holder["seen"] = raw, seen
                return seen
        else:
            def run(**arguments):
                from .decorators import door_var
                call, holder = _call_var.get()
                token = door_var.set(None)
                try:
                    raw, seen = call()
                finally:
                    door_var.reset(token)
                holder["result"], holder["seen"] = raw, seen
                return seen
        run.__name__ = run.__qualname__ = name
        run.__doc__ = None
        if params:
            run.__signature__ = inspect.Signature([
                inspect.Parameter(p, inspect.Parameter.KEYWORD_ONLY, default=None) for p in params])
        else:
            run.__signature__ = inspect.Signature(
                [inspect.Parameter("arguments", inspect.Parameter.VAR_KEYWORD)])
        from .decorators import agentx_protect
        fn = agentx_protect(agent_id=agent_id)(run)
        _protected[key] = fn
        return fn


def _fits(arguments, params):
    return isinstance(arguments, dict) and all(isinstance(k, str) for k in arguments) and (
        params is None or set(arguments) <= set(params))


def _stopped(out):
    from .decorators import AgentXBlock, HeldNow
    return isinstance(out, (AgentXBlock, HeldNow))


def _prepared(agent_id, name, arguments, param_names, is_async):
    params = _parameters(param_names or ())
    if not _fits(arguments, params):
        params = None
        if not isinstance(arguments, dict) or not all(isinstance(k, str) for k in arguments):
            arguments = {"input": arguments}
    return _protected_for(agent_id, name, params, is_async), arguments


def _halted_words(exc):
    """A loop breaker's halt, as the tool's output: never raised into the framework's run."""
    return ("AgentX halted this tool: %s Stop retrying it, and tell the user what you could not "
            "do." % (str(exc).strip() or "the same call kept being stopped."))


def _stops_raised():
    """The decorator's stops that arrive raised rather than returned: a policy file it cannot read
    (fail closed, recorded refused) and a block for a strictly typed tool. As the tool's output,
    never raised into the framework's run."""
    from .decorators import AgentXPolicyLoadError, AgentXSecurityBlock
    return (AgentXPolicyLoadError, AgentXSecurityBlock)


def _raised_words(exc):
    return str(exc).strip() or ("AgentX stopped this call (%s), so it was not run. Tell the user."
                                % type(exc).__name__)


def _answer(holder, out, rebuild):
    """(ran, what the caller gets). A result the check scrubbed (the gateway asked to blank an
    identifier) reaches the caller scrubbed: rebuilt in the framework's own shape where the
    framework wraps it, else as the scrubbed value itself."""
    if "result" in holder and not _stopped(out):
        if out is not holder.get("seen"):
            if rebuild is None:
                return True, out
            try:
                return True, rebuild(holder["result"], out)
            except Exception:
                return True, out
        return True, holder["result"]
    return False, str(out)


UNCHECKED_POLICY = "AgentX could not check this call"


def _cannot_check(agent_id, name, exc):
    """(stop it, its words) for a call the wrapper could not check. Fail closed: blocking, the
    call is stopped and recorded as refused (it did not run); watching, it runs, counted and said
    as a check that failed (the session summary's fail-open count). Never "nothing found"."""
    from .decorators import _record_shield_failopen, _resolve_enforcement, trace_id_var
    try:
        enforcing = _resolve_enforcement() == "enforce"
    except Exception:
        enforcing = True
    if not enforcing:
        # It runs unchecked: counted and said as a check that failed open.
        try:
            _record_shield_failopen(name, exc)
        except Exception:
            pass
        return False, None
    try:
        from . import db
        db.log_intercept(trace_id_var.get() or None, agent_id, name, None, UNCHECKED_POLICY,
                         db.REFUSED_STATUS)
    except Exception:
        pass
    return True, ("AgentX could not check this call on '%s' (%s), so it was not run. Tell the "
                  "user it needs a look." % (name, type(exc).__name__))


def unchecked(agent_id, name, exc, call):
    """(ran, what the caller gets) for a call that could not be checked (`_cannot_check`)."""
    stop, words = _cannot_check(agent_id, name, exc)
    return (False, words) if stop else (True, call()[0])


async def unchecked_async(agent_id, name, exc, call):
    stop, words = _cannot_check(agent_id, name, exc)
    return (False, words) if stop else (True, (await call())[0])


# The tool's own argument named `receipt_id` is its argument, never the retry control the
# decorator reads from a decorated function's keywords.
_DOOR = {"receipt_is_argument": True}


def check(agent_id, name, arguments, param_names, call, rebuild=None):
    """Run `call()` (returning (what the caller gets, what the check reads)) through the
    decorator's check for tool `name`. Returns (True, what the caller gets) when it ran, else
    (False, the stop's words). A failure to make the check runs the call unchecked, said once."""
    from .decorators import AgentXCircuitBreakerTripped, door_var
    try:
        fn, arguments = _prepared(agent_id, name, arguments, param_names, False)
    except Exception as exc:
        return unchecked(agent_id, name, exc, call)
    holder = {}
    tokens = (_call_var.set((call, holder)), door_var.set(dict(_DOOR)))
    try:
        out = fn(**arguments)
    except AgentXCircuitBreakerTripped as exc:
        return False, _halted_words(exc)
    except _stops_raised() as exc:
        return False, _raised_words(exc)
    finally:
        door_var.reset(tokens[1])
        _call_var.reset(tokens[0])
    return _answer(holder, out, rebuild)


async def check_async(agent_id, name, arguments, param_names, call, rebuild=None):
    """`check` for an awaitable `call()`."""
    from .decorators import AgentXCircuitBreakerTripped, door_var
    try:
        fn, arguments = _prepared(agent_id, name, arguments, param_names, True)
    except Exception as exc:
        return await unchecked_async(agent_id, name, exc, call)
    holder = {}
    tokens = (_call_var.set((call, holder)), door_var.set(dict(_DOOR)))
    try:
        out = await fn(**arguments)
    except AgentXCircuitBreakerTripped as exc:
        return False, _halted_words(exc)
    except _stops_raised() as exc:
        return False, _raised_words(exc)
    finally:
        door_var.reset(tokens[1])
        _call_var.reset(tokens[0])
    return _answer(holder, out, rebuild)


# --- one session per framework run -----------------------------------------------------------------
# A run of an agent (LangGraph's `invoke`/`stream`, the Agents SDK's `Runner.run`, CrewAI's `kickoff`)
# is one session: its tool calls are linked to each other (the Sensitive Data Leaving check, the
# loop breaker) and to no other run's, so a server running many users' conversations in one process
# never links one user's read to another's send. Set at the run's entry when no session is in force;
# the tasks and threads the run starts carry it. A run inside a session the app started keeps it.

def _trace_var():
    from .decorators import trace_id_var
    return trace_id_var


def _in_a_session():
    """True when a session the app or a run started is in force; a session the SDK started on its
    own for a call made outside any run is not one, and a run replaces it."""
    from .decorators import adhoc_session_var, trace_id_var
    current = trace_id_var.get()
    return bool(current) and current != adhoc_session_var.get()


def scope_sync(fn):
    @functools.wraps(fn)
    def scoped(*args, **kwargs):
        var = _trace_var()
        if _in_a_session():
            return fn(*args, **kwargs)
        token = var.set(str(uuid.uuid4()))
        try:
            return fn(*args, **kwargs)
        finally:
            var.reset(token)
    setattr(scoped, _PATCHED, True)
    return scoped


def scope_async(fn):
    @functools.wraps(fn)
    async def scoped(*args, **kwargs):
        var = _trace_var()
        if _in_a_session():
            return await fn(*args, **kwargs)
        token = var.set(str(uuid.uuid4()))
        try:
            return await fn(*args, **kwargs)
        finally:
            var.reset(token)
    setattr(scoped, _PATCHED, True)
    return scoped


def scope_iter(fn):
    """A run that is a generator (`stream`): each step runs in the run's own context, so the
    session is never left set in the caller's between steps."""
    @functools.wraps(fn)
    def scoped(*args, **kwargs):
        var = _trace_var()
        if _in_a_session():
            return fn(*args, **kwargs)
        ctx = contextvars.copy_context()
        ctx.run(var.set, str(uuid.uuid4()))
        steps = ctx.run(fn, *args, **kwargs)

        def run():
            while True:
                try:
                    item = ctx.run(next, steps)
                except StopIteration:
                    return
                yield item
        return run()
    setattr(scoped, _PATCHED, True)
    return scoped


def scope_aiter(fn):
    """`astream`: each step runs as a task in the run's own context (Python 3.11 and later; on
    3.10 the session is set for the iteration, in the caller's task)."""
    @functools.wraps(fn)
    def scoped(*args, **kwargs):
        var = _trace_var()
        if _in_a_session():
            return fn(*args, **kwargs)
        ctx = contextvars.copy_context()
        ctx.run(var.set, str(uuid.uuid4()))
        steps = ctx.run(fn, *args, **kwargs)

        async def run():
            loop = asyncio.get_running_loop()
            if sys.version_info >= (3, 11):
                while True:
                    try:
                        item = await loop.create_task(steps.__anext__(), context=ctx)
                    except StopAsyncIteration:
                        return
                    yield item
            # Python 3.10 cannot give a task a context: each step's task is created with the run's
            # session set and the caller's put back at once, so the caller never keeps it.
            while True:
                token = var.set(ctx[var])
                try:
                    step = asyncio.ensure_future(steps.__anext__())
                finally:
                    var.reset(token)
                try:
                    item = await step
                except StopAsyncIteration:
                    return
                yield item
        return run()
    setattr(scoped, _PATCHED, True)
    return scoped


def patch_langgraph_module(module):
    """A LangGraph run (`Pregel.stream`, `astream`, and `invoke`/`ainvoke`, which go through them)
    is one session."""
    pregel = getattr(module, "Pregel")
    if getattr(pregel.stream, _PATCHED, False):
        return
    pregel.stream = scope_iter(pregel.stream)
    pregel.astream = scope_aiter(pregel.astream)
    pregel.invoke = scope_sync(pregel.invoke)
    pregel.ainvoke = scope_async(pregel.ainvoke)


def patch_crew_agent_module(module):
    """A CrewAI agent run on its own (`Agent.kickoff`, `kickoff_async`) is one session."""
    agent = getattr(module, "Agent")
    if getattr(agent.kickoff, _PATCHED, False):
        return
    agent.kickoff = scope_sync(agent.kickoff)
    if hasattr(agent, "kickoff_async"):
        agent.kickoff_async = scope_async(agent.kickoff_async)


def patch_flow_module(module):
    """A CrewAI Flow run (`Flow.kickoff`, `kickoff_async`) is one session."""
    flow = getattr(module, "Flow")
    if getattr(flow.kickoff, _PATCHED, False):
        return
    flow.kickoff = scope_sync(flow.kickoff)
    if hasattr(flow, "kickoff_async"):
        flow.kickoff_async = scope_async(flow.kickoff_async)


def patch_task_module(module):
    """A CrewAI task run asynchronously (`Task.execute_async`) runs in a thread of its own,
    which starts with no session: the thread is started in its crew's run's context, so its calls
    stay in that run. Done only for the release shape known (a thread on `_execute_task_async` with
    (agent, context, tools, future)); another shape is left as it is."""
    task = getattr(module, "Task")
    execute_async = getattr(task, "execute_async", None)
    if (execute_async is None or getattr(execute_async, _PATCHED, False)
            or getattr(task, "_execute_task_async", None) is None):
        return
    try:
        params = list(inspect.signature(execute_async).parameters)
    except (TypeError, ValueError):
        return
    if params[:4] != ["self", "agent", "context", "tools"]:
        return
    from concurrent.futures import Future

    @functools.wraps(execute_async)
    def carried(self, agent=None, context=None, tools=None):
        future = Future()
        ctx = contextvars.copy_context()
        threading.Thread(daemon=True, target=ctx.run,
                         args=(self._execute_task_async, agent, context, tools, future)).start()
        return future

    setattr(carried, _PATCHED, True)
    task.execute_async = carried


def patch_crew_module(module):
    """A CrewAI run (`Crew.kickoff`, `kickoff_async`) is one session."""
    crew = getattr(module, "Crew")
    if getattr(crew.kickoff, _PATCHED, False):
        return
    crew.kickoff = scope_sync(crew.kickoff)
    if hasattr(crew, "kickoff_async"):
        crew.kickoff_async = scope_async(crew.kickoff_async)


def _text_of(result):
    """What the check reads from a framework's tool output: a message's content, else the value."""
    content = getattr(result, "content", None)
    return content if content is not None else result


# --- LangChain and LangGraph -------------------------------------------------------------------------

LANGCHAIN = "langchain"


def _langchain_skip(tool):
    """A tool checked elsewhere: its function is decorated, or it is an MCP adapter tool."""
    for attr in ("func", "coroutine"):
        fn = getattr(tool, attr, None)
        if fn is None:
            continue
        if already_protected(fn):
            return True
        if (getattr(fn, "__module__", "") or "").startswith("langchain_mcp_adapters"):
            return True
    return False


def _langchain_arguments(tool, tool_input):
    """The call's arguments by name: a dict as given (without the arguments the framework injects),
    a string as the tool's one argument."""
    names = []
    try:
        names = list((tool.args or {}).keys())
    except Exception:
        pass
    if isinstance(tool_input, dict):
        args = tool_input.get("args") if tool_input.get("type") == "tool_call" else tool_input
        try:
            filtered = tool._filter_injected_args(args)
            if isinstance(filtered, dict):
                args = filtered
        except Exception:
            pass
        return (dict(args) if isinstance(args, dict) else {"input": args}), names
    if len(names) == 1:
        return {names[0]: tool_input}, names
    return {"input": tool_input}, names


def _langchain_stop_output(module, text, kwargs, tool):
    tool_call_id = kwargs.get("tool_call_id")
    try:
        return module._format_output(text, None, tool_call_id, tool.name, "error")
    except Exception:
        if not tool_call_id:
            return text
        from langchain_core.messages import ToolMessage
        return ToolMessage(content=text, tool_call_id=tool_call_id, name=tool.name, status="error")


def _safely(skip, tool):
    """A skip test that fails is not a reason to skip the check."""
    try:
        return bool(skip(tool))
    except Exception:
        return False


def _name(tool):
    name = getattr(tool, "name", None)
    return name if isinstance(name, str) and name else type(tool).__name__


def _langchain_rebuild(raw, scrubbed):
    """A scrubbed result in LangChain's shape: a message keeps its fields, with the new content."""
    if getattr(raw, "content", None) is not None and hasattr(raw, "model_copy"):
        return raw.model_copy(update={"content": scrubbed})
    return scrubbed


def patch_langchain_module(module):
    """Wrap `BaseTool.run` and `BaseTool.arun` in `langchain_core.tools.base`."""
    base = getattr(module, "BaseTool")
    run, arun = base.run, base.arun
    if getattr(run, _PATCHED, False):
        return

    def checked_run(self, tool_input, *args, **kwargs):
        if _safely(_langchain_skip, self):
            return run(self, tool_input, *args, **kwargs)

        def call():
            raw = run(self, tool_input, *args, **kwargs)
            return raw, _text_of(raw)
        try:
            arguments, names = _langchain_arguments(self, tool_input)
        except Exception as exc:
            ran, value = unchecked(LANGCHAIN, _name(self), exc, call)
        else:
            ran, value = check(LANGCHAIN, _name(self), arguments, names, call, _langchain_rebuild)
        return value if ran else _langchain_stop_output(module, value, kwargs, self)

    async def checked_arun(self, tool_input, *args, **kwargs):
        if _safely(_langchain_skip, self):
            return await arun(self, tool_input, *args, **kwargs)

        async def call():
            raw = await arun(self, tool_input, *args, **kwargs)
            return raw, _text_of(raw)
        try:
            arguments, names = _langchain_arguments(self, tool_input)
        except Exception as exc:
            ran, value = await unchecked_async(LANGCHAIN, _name(self), exc, call)
        else:
            ran, value = await check_async(LANGCHAIN, _name(self), arguments, names, call,
                                           _langchain_rebuild)
        return value if ran else _langchain_stop_output(module, value, kwargs, self)

    for fn, orig in ((checked_run, run), (checked_arun, arun)):
        fn.__name__, fn.__qualname__, fn.__doc__ = orig.__name__, orig.__qualname__, orig.__doc__
        setattr(fn, _PATCHED, True)
    base.run = checked_run
    base.arun = checked_arun


# --- The OpenAI Agents SDK ---------------------------------------------------------------------------

OPENAI_AGENTS = "openai_agents"
_AGENTS_INVOKE = "_invoke_function_tool_with_metadata"


def _agents_skip(function_tool):
    """An MCP tool (checked by the MCP client patch) or a function already decorated."""
    # Newer releases say where a tool came from.
    origin = getattr(function_tool, "_tool_origin", None) or getattr(function_tool, "tool_origin",
                                                                     None)
    if str(getattr(getattr(origin, "type", None), "value", getattr(origin, "type", ""))) == "mcp":
        return True
    invoker = getattr(function_tool, "on_invoke_tool", None)
    inner = getattr(invoker, "func", None) or invoker
    where = "%s.%s" % (getattr(inner, "__module__", ""), getattr(inner, "__qualname__", ""))
    if "agents.mcp" in where or "invoke_mcp_tool" in where:
        return True
    try:
        wrapped = function_tool.__wrapped__
    except Exception:
        wrapped = None
    if wrapped is not None:
        return already_protected(wrapped)
    # An older release keeps the app's function in the invoker's closures only, a level or two in.
    return _closure_holds_protected(inner)


def _closure_holds_protected(fn, depth=2):
    """True when a function in `fn`'s closures (to `depth` levels: the invoker, then the tool's own
    function, never what that function closes over) carries `@agentx_protect`."""
    if depth <= 0:
        return False
    for cell in getattr(fn, "__closure__", None) or ():
        try:
            value = cell.cell_contents
        except ValueError:
            continue
        if callable(value) and (already_protected(value)
                                or _closure_holds_protected(value, depth - 1)):
            return True
    return False


def _agents_arguments(function_tool, arguments):
    names = []
    try:
        names = list(((function_tool.params_json_schema or {}).get("properties") or {}).keys())
    except Exception:
        pass
    try:
        parsed = json.loads(arguments) if isinstance(arguments, str) and arguments.strip() else {}
    except ValueError:
        parsed = {"input": arguments}
    return (parsed if isinstance(parsed, dict) else {"input": parsed}), names


def _agents_stop(result_type, words):
    """A stop in the shape the runner expects. Marked as the SDK's own error output, so a tool that
    declares an output type is not checked against it (the stop's words would fail that check and
    end the run)."""
    if result_type is None:
        return words
    try:
        return result_type(words, is_sdk_generated_error=True)
    except TypeError:
        return result_type(words)


def _wrap_agents_invoke(invoke, result_type=None):
    if getattr(invoke, _PATCHED, False):
        return invoke

    async def checked(*args, **kwargs):
        function_tool = kwargs.get("function_tool", args[0] if args else None)
        arguments = kwargs.get("arguments", args[2] if len(args) > 2 else None)
        if function_tool is None or _safely(_agents_skip, function_tool):
            return await invoke(*args, **kwargs)
        async def call():
            raw = await invoke(*args, **kwargs)
            return raw, getattr(raw, "output", raw) if result_type is not None else raw

        try:
            parsed, names = _agents_arguments(function_tool, arguments)
        except Exception as exc:
            ran, value = await unchecked_async(OPENAI_AGENTS, _name(function_tool), exc, call)
            return value if ran else _agents_stop(result_type, value)

        def rebuild(raw, scrubbed):
            if result_type is not None and hasattr(raw, "output"):
                import dataclasses
                return dataclasses.replace(raw, output=scrubbed)
            return scrubbed
        ran, value = await check_async(OPENAI_AGENTS, getattr(function_tool, "name", "tool"),
                                       parsed, names, call, rebuild)
        return value if ran else _agents_stop(result_type, value)

    checked.__name__, checked.__qualname__ = invoke.__name__, invoke.__qualname__
    setattr(checked, _PATCHED, True)
    return checked


def _wrap_on_invoke(function_tool):
    """An older release (before the runner's invoke helper): each tool's own `on_invoke_tool`,
    wrapped when the tool is made. Those releases keep nothing else on it."""
    invoker = function_tool.on_invoke_tool
    if getattr(invoker, _PATCHED, False) or _safely(_agents_skip, function_tool):
        return

    async def checked(ctx, arguments):
        async def call():
            raw = await invoker(ctx, arguments)
            return raw, raw

        try:
            parsed, names = _agents_arguments(function_tool, arguments)
        except Exception as exc:
            return (await unchecked_async(OPENAI_AGENTS, _name(function_tool), exc, call))[1]
        ran, value = await check_async(OPENAI_AGENTS, getattr(function_tool, "name", "tool"),
                                       parsed, names, call)
        return value

    setattr(checked, _PATCHED, True)
    function_tool.on_invoke_tool = checked


def patch_agents_tool_module(module):
    """Wrap where `agents.tool` invokes a function tool: the helper the runner calls, when this
    release has it (the tool object is then left as the app made it); in an older release, each
    tool's `on_invoke_tool` as the tool is made."""
    invoke = getattr(module, _AGENTS_INVOKE, None)
    if invoke is not None:
        setattr(module, _AGENTS_INVOKE, _wrap_agents_invoke(
            invoke, getattr(module, "_FunctionToolInvocationResult")))
        return
    tool_class = getattr(module, "FunctionTool")
    post_init = getattr(tool_class, "__post_init__", None)
    if getattr(post_init, _PATCHED, False):
        return

    def checked_post_init(self, *args, **kwargs):
        if post_init is not None:
            post_init(self, *args, **kwargs)
        try:
            _wrap_on_invoke(self)
        except Exception as exc:
            # Fail closed: blocking, the tool answers that it could not be checked; watching, it
            # runs, counted as a check that failed open.
            stop, words = _cannot_check(OPENAI_AGENTS, _name(self), exc)
            if stop:
                async def refuse(ctx, arguments, _words=words):
                    return _words
                try:
                    self.on_invoke_tool = refuse
                except Exception:
                    pass

    setattr(checked_post_init, _PATCHED, True)
    tool_class.__post_init__ = checked_post_init


def patch_agents_execution_module(module):
    """The runner's own reference to the helper, bound when it imported `agents.tool`: replaced by
    the checked one when `agents.tool` was imported before AgentX was armed."""
    current = getattr(module, _AGENTS_INVOKE, None)
    if current is None or getattr(current, _PATCHED, False):
        return
    tool_module = sys.modules.get("agents.tool")
    if tool_module is not None:
        patch_agents_tool_module(tool_module)
        setattr(module, _AGENTS_INVOKE, getattr(tool_module, _AGENTS_INVOKE))


# --- CrewAI ------------------------------------------------------------------------------------------

CREWAI = "crewai"


def _crewai_skip(tool):
    fn = getattr(tool, "func", None)
    return fn is not None and already_protected(fn)


def _crewai_arguments(tool, given):
    names = []
    try:
        names = list(tool.args_schema.model_json_schema().get("properties", {}).keys())
    except Exception:
        pass
    try:
        parsed = tool._parse_args(given)
    except Exception:
        parsed = given
    if isinstance(parsed, str):
        try:
            parsed = json.loads(parsed)
        except ValueError:
            pass
    return (dict(parsed) if isinstance(parsed, dict) else {"input": parsed}), names


def patch_crewai_module(module):
    """Wrap `CrewStructuredTool.invoke` and `ainvoke` in `crewai.tools.structured_tool`."""
    tool_class = getattr(module, "CrewStructuredTool")
    invoke, ainvoke = tool_class.invoke, tool_class.ainvoke
    if getattr(invoke, _PATCHED, False):
        return

    def checked_invoke(self, input, *args, **kwargs):
        if _safely(_crewai_skip, self):
            return invoke(self, input, *args, **kwargs)
        def call():
            raw = invoke(self, input, *args, **kwargs)
            return raw, raw

        try:
            arguments, names = _crewai_arguments(self, input)
        except Exception as exc:
            return unchecked(CREWAI, _name(self), exc, call)[1]
        ran, value = check(CREWAI, self.name, arguments, names, call)
        return value

    async def checked_ainvoke(self, input, *args, **kwargs):
        if _safely(_crewai_skip, self):
            return await ainvoke(self, input, *args, **kwargs)
        async def call():
            raw = await ainvoke(self, input, *args, **kwargs)
            return raw, raw

        try:
            arguments, names = _crewai_arguments(self, input)
        except Exception as exc:
            return (await unchecked_async(CREWAI, _name(self), exc, call))[1]
        ran, value = await check_async(CREWAI, self.name, arguments, names, call)
        return value

    for fn, orig in ((checked_invoke, invoke), (checked_ainvoke, ainvoke)):
        fn.__name__, fn.__qualname__, fn.__doc__ = orig.__name__, orig.__qualname__, orig.__doc__
        setattr(fn, _PATCHED, True)
    tool_class.invoke = checked_invoke
    tool_class.ainvoke = checked_ainvoke
