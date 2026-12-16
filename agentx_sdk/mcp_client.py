"""MCP client sessions, checked and recorded inside the agent's own process.

`agentx run python app.py` and `agentx_sdk.instrument()` patch the MCP Python client's
`ClientSession.call_tool` (`instrumentation.py` decides when). Each call then goes through the same
check-and-record code as `@agentx_protect`: the same rules, posture, ledger rows, turn, result shape
and record link, with no decorator in the app and nothing changed in each server's MCP config.

What a call is called: `mcp__<server>__<tool>`, spelled as Claude Code spells it (each character
outside A-Za-z0-9_- becomes one `_`, case kept), so one team rule matches here and in Claude Code.
`<server>` is, in order: the name the developer gave the server in the framework (the OpenAI Agents
SDK's `name=`), the server's own `serverInfo.name` (any server can claim any name, so the ledger's
`instrumentation` table marks it as reported by the server), then the command or the URL's host.

How a call is read: as the agentx-mcp proxy reads it, the tool's own name in front of its argument
values and the server's declared input schema, so one call gets one verdict through either route.

What a stop returns: the proxy's wording, as a tool error the model reads (`isError`), with
`_meta.agentx` saying it was AgentX's decision (`blocked` or `held`) and its receipt. A call that
needs a person's approval is not waited on here (an MCP client may time out in seconds): it is
answered at once, not run, and the model is told to tell the user.

What it cannot see: tools defined in the agent's own code (a LangChain `@tool`, an OpenAI function
tool), and MCP calls the model provider makes from its own servers. Never raises into the app: a
patch that cannot apply says so loudly and leaves the client as it was.
"""
import contextvars
import functools
from collections.abc import Mapping
import inspect
import re
import sys
import threading

AGENT_ID = "mcp_client"

_SPELL = re.compile(r"[^A-Za-z0-9_-]")
# The agentx-mcp proxy adds this to the server's name in the handshake; it is not the server's name.
_PROXY_SUFFIX = re.compile(r" \(agentx: (?:watching|enforcing)\)$")
_PATCHED = "__agentx_patched__"

# The command or host of the transport a session is being opened on, read when it is made.
_transport_var = contextvars.ContextVar("agentx_mcp_transport", default=None)
# The call in flight: (call_tool, session, args, kwargs, holder), for the function the check runs.
_run_var = contextvars.ContextVar("agentx_mcp_run", default=None)

_protected = {}
_protected_lock = threading.Lock()
_noted = set()
_said = set()


def spell(text):
    """A name as Claude Code writes it into `mcp__<server>__<tool>`."""
    return _SPELL.sub("_", str(text))


def qualified(server, tool):
    return "mcp__%s__%s" % (spell(server), spell(tool))


class McpToolError(Exception):
    """The server answered the call with an error result (`isError`). Raised only between the
    check and this module, so the call is recorded as one that failed; the caller gets the
    server's own result back, as without AgentX."""

    def __init__(self, result):
        super().__init__("the MCP server answered with an error")
        self.result = result


def _say_once(key, text):
    if key in _said:
        return
    _said.add(key)
    try:
        print(text, file=sys.stderr)
    except Exception:
        pass


# --- the server's name ---------------------------------------------------------------------------

def _server_info_name(session):
    name = getattr(session, "_agentx_server_info", None)
    if not name:
        info = getattr(session, "server_info", None)          # mcp 2.x keeps it on the session
        name = getattr(info, "name", None)
    if isinstance(name, str) and name.strip():
        return _PROXY_SUFFIX.sub("", name.strip())
    return None


def server_of(session):
    """(name, source) for the server a session talks to: `developer`, `server` (reported by the
    server) or `transport`, in that order; ("unknown", "unknown") with none."""
    for name, source in ((getattr(session, "_agentx_dev_name", None), "developer"),
                         (_server_info_name(session), "server"),
                         (getattr(session, "_agentx_transport", None), "transport")):
        if isinstance(name, str) and name.strip():
            return name.strip(), source
    return "unknown", "unknown"


def _note_server(name, source):
    key = (spell(name), source)
    if key in _noted:
        return
    _noted.add(key)
    try:
        from . import db
        db.record_instrumentation("server", key[0], source, detail=name)
    except Exception:
        pass
    if "__" in key[0]:
        _say_once(("dunder", key[0]),
                  "⚠️  [AgentX] The MCP server '%s' has '__' in its name. AgentX names its tools "
                  "mcp__%s__<tool> as Claude Code does, but the gateway and the Claude Code hook read "
                  "the server as '%s'. A rule on a tool's own name still matches it." %
                  (name, key[0], key[0].split("__", 1)[0]))


# --- the check ---------------------------------------------------------------------------------------

def _result_object(result):
    """What the decorator records the result's shape and record link from: the object the tool
    returned (its structured content, or JSON in its text), else the result as a dict."""
    try:
        data = result.model_dump(by_alias=True, exclude_none=True, mode="json")
    except Exception:
        return result
    try:
        from . import _hook_note
        obj = _hook_note.result_object(data)
        return obj if obj is not None else data
    except Exception:
        return data


def _say_unhonoured(targets):
    try:
        from .decorators import _unhonoured_scrub_targets
        unhonoured = _unhonoured_scrub_targets(targets)
        if unhonoured:
            print("⚠️  [AgentX SDK] Asked to scrub %s, which this build cannot redact. Those "
                  "values were NOT removed." % unhonoured, file=sys.stderr)
    except Exception:
        pass


def _scrubbed(result, targets, tool):
    """The server's result with the PII the gateway named scrubbed from every string in it: text,
    resources, structured content, `_meta`, an error's words. An image's or audio's data is
    kept as it came (encoded media, no text to read). A resource sent as a blob cannot be read
    as text, so a result holding one is withheld, as is any result that cannot be scrubbed:
    never returned as it was."""
    try:
        from .decorators import _scrub_pii
        data = result.model_dump(by_alias=True, exclude_none=True, mode="json")
        media = {}
        for i, item in enumerate(data.get("content") or []):
            if not isinstance(item, dict):
                raise ValueError("a content item that is not an object")
            if isinstance(item.get("resource"), dict) and "blob" in item["resource"]:
                raise ValueError("a resource sent as a blob")
            if item.get("type") in ("image", "audio") and "data" in item:
                media[i] = item.pop("data")
        data = _scrub_pii(data, targets)
        for i, value in media.items():
            data["content"][i]["data"] = value
        return type(result).model_validate(data)
    except Exception:
        return _error_result("AgentX withheld what '%s' returned: it was asked to remove %s from "
                             "it and could not. Tell the user." %
                             (tool, ", ".join(str(t) for t in targets)), "blocked")


def _query(*args, **arguments):
    """The text the keyless check reads: the tool's own name, then its argument values, as the
    agentx-mcp proxy builds it (`_flatten_call`)."""
    from .decorators import door_var
    from .mcp_proxy import _flatten_call
    door = door_var.get() or {}
    return _flatten_call(door.get("bare_name"), arguments)


def _protected_for(name):
    """The checked function for one tool name, made once: the decorator's own code, around a
    function that runs the call in flight (`_run_var`)."""
    with _protected_lock:
        fn = _protected.get(name)
        if fn is not None:
            return fn

        async def run(**arguments):
            call_tool, session, args, kwargs, holder = _run_var.get()
            try:
                result = await call_tool(session, *args, **kwargs)
            except Exception as exc:
                # The server's own failure (a JSON-RPC error arrives as McpError, carrying the
                # server's words): marked, so the caller can scrub its message.
                holder["raised"] = exc
                raise
            holder["result"] = result
            if _is_error(result):
                raise McpToolError(result)
            return _result_object(result)

        run.__name__ = run.__qualname__ = name
        run.__doc__ = None
        run.__signature__ = inspect.Signature(
            [inspect.Parameter("arguments", inspect.Parameter.VAR_KEYWORD)])
        from .decorators import agentx_protect
        fn = agentx_protect(agent_id=AGENT_ID, extract_query_func=_query)(run)
        _protected[name] = fn
        return fn


def _is_error(result):
    """The result's error flag under either `mcp` release's name: `isError` (1.x), `is_error`
    (2.x, which renamed its fields to snake case; the wire still says `isError`)."""
    for attr in ("is_error", "isError"):
        value = getattr(result, attr, None)
        if value is not None:
            return bool(value)
    return False


def _error_result(text, decision, receipt_id=None, policy=None):
    from mcp import types
    meta = {"decision": decision}
    if receipt_id:
        meta["receipt_id"] = receipt_id
    if policy:
        meta["policy"] = policy
    # Built from the wire's own JSON, which every `mcp` release reads: 2.x renamed the Python
    # argument names (`isError` -> `is_error`), not the protocol's.
    return types.CallToolResult.model_validate({
        "content": [{"type": "text", "text": text}], "isError": True,
        "_meta": {"agentx": meta}})


def _blocked(block, tool, tripped=False):
    from .mcp_proxy import _coaching_text
    decision = {"challenge_text": getattr(block, "challenge", None) or None,
                "preferred_alternative": getattr(block, "safe_path", None) or None}
    return _error_result(_coaching_text(decision, tripped, tool), "blocked",
                         getattr(block, "receipt_id", None), getattr(block, "policy", None))


def _held(held, tool):
    # Nothing waits on this route and an approval given later does not run it, so the text never
    # says it is waiting: the person is told, and the call is not tried again.
    text = ("AgentX held this call on '%s' before it ran: it needs a person's approval (%s), so it "
            "was not run. Tell the user it needs their approval. Do not retry it." %
            (tool, held.policy))
    return _error_result(text, "held", held.receipt_id, held.policy)


def _check(call_tool):
    @functools.wraps(call_tool)
    async def checked_call_tool(self, *args, **kwargs):
        name = args[0] if args else kwargs.get("name")
        arguments = args[1] if len(args) > 1 else kwargs.get("arguments")
        if not isinstance(name, str) or not name:
            return await call_tool(self, *args, **kwargs)
        try:
            from .decorators import (door_var, AgentXBlock, AgentXCircuitBreakerTripped,
                                     AgentXSecurityBlock, HeldNow)
            server, source = server_of(self)
            full = qualified(server, name)
            fn = _protected_for(full)
            declared = (getattr(self, "_agentx_declared", None) or {}).get(name)
        except Exception as exc:
            _say_once("check", "⚠️  [AgentX] Could not check MCP tool calls (%s); they run "
                               "unchecked and unrecorded." % exc)
            return await call_tool(self, *args, **kwargs)
        # The check reads a plain copy and the real call sends that same copy, so the server never
        # gets arguments the check did not see. Arguments that are not a mapping are not sent.
        if arguments is None:
            arguments = {}
        elif isinstance(arguments, Mapping):
            arguments = dict(arguments)
            if not all(isinstance(k, str) for k in arguments):
                return _error_result("AgentX did not run this call on '%s': some of its argument "
                                     "names are not text, so AgentX could not check its "
                                     "arguments." % name, "blocked")
            if len(args) > 1:
                args = (args[0], arguments) + tuple(args[2:])
            else:
                kwargs = dict(kwargs, arguments=arguments)
        else:
            return _error_result("AgentX did not run this call on '%s': its arguments are a %s, "
                                 "not names and values, so AgentX could not check them." %
                                 (name, type(arguments).__name__), "blocked")
        holder = {}
        door = {"arguments": arguments, "bare_name": name, "receipt_is_argument": True,
                "name_leads": True, "declared_args": declared, "own_tool_door": True,
                "no_hold_wait": True}
        door_token = door_var.set(door)
        run_token = _run_var.set((call_tool, self, args, kwargs, holder))
        try:
            out = await fn(**arguments)
        except McpToolError:
            if door.get("scrub_targets"):
                # The decorator says what it cannot redact only for a result it returns; an error
                # result never reaches it, so it is said here, in the same words.
                _say_unhonoured(door["scrub_targets"])
                return _scrubbed(holder["result"], door["scrub_targets"], name)
            return holder["result"]
        except AgentXCircuitBreakerTripped as exc:
            return _blocked(exc, name, tripped=True)
        except AgentXSecurityBlock as exc:
            return _blocked(exc, name)
        except Exception as exc:
            # A server that answers with a protocol error: frameworks put its message into the
            # tool output the model reads, so with scrub targets it is scrubbed first, like an
            # error result. Without targets, or for any other failure, it raises as before.
            if holder.get("raised") is not exc or not door.get("scrub_targets"):
                raise
            targets = door["scrub_targets"]
            _say_unhonoured(targets)
            try:
                from .decorators import _scrub_pii
                text = str(_scrub_pii(str(exc), targets))
            except Exception:
                text = ("AgentX withheld the error '%s' returned: it was asked to remove %s from "
                        "it and could not. Tell the user." % (name, ", ".join(map(str, targets))))
            return _error_result(text, "error")
        finally:
            for var, token in ((door_var, door_token), (_run_var, run_token)):
                try:
                    var.reset(token)
                except Exception:
                    pass
            _note_server(server, source)
        if "result" in holder and not isinstance(out, (AgentXBlock, HeldNow)):
            if door.get("scrub_targets"):
                return _scrubbed(holder["result"], door["scrub_targets"], name)
            return holder["result"]
        if isinstance(out, HeldNow):
            return _held(out, name)
        if isinstance(out, AgentXBlock) and not out.no_verdict:
            return _blocked(out, name)
        # Any other answer of the check's own, in words, as an error the model reads.
        return _error_result(str(out), "blocked", getattr(out, "receipt_id", None), getattr(out, "policy", None))

    setattr(checked_call_tool, _PATCHED, True)
    return checked_call_tool


# --- what the session learns about its server ------------------------------------------------------

def _keep_server_info(initialize):
    @functools.wraps(initialize)
    async def initialize_and_keep(self, *args, **kwargs):
        result = await initialize(self, *args, **kwargs)
        try:
            info = getattr(result, "serverInfo", None) or getattr(result, "server_info", None)
            name = getattr(info, "name", None)
            if isinstance(name, str):
                self._agentx_server_info = name
        except Exception:
            pass
        return result
    setattr(initialize_and_keep, _PATCHED, True)
    return initialize_and_keep


def _keep_declared(list_tools):
    @functools.wraps(list_tools)
    async def list_tools_and_keep(self, *args, **kwargs):
        result = await list_tools(self, *args, **kwargs)
        try:
            from .decorators import _schema_declared_args
            declared = self.__dict__.setdefault("_agentx_declared", {})
            for tool in getattr(result, "tools", None) or ():
                schema = getattr(tool, "inputSchema", None) or getattr(tool, "input_schema", None)
                if isinstance(getattr(tool, "name", None), str) and isinstance(schema, dict):
                    declared[tool.name] = _schema_declared_args(schema)
        except Exception:
            pass
        return result
    setattr(list_tools_and_keep, _PATCHED, True)
    return list_tools_and_keep


def _keep_transport(init):
    @functools.wraps(init)
    def init_and_keep(self, *args, **kwargs):
        init(self, *args, **kwargs)
        try:
            self._agentx_transport = _transport_var.get()
        except Exception:
            pass
    setattr(init_and_keep, _PATCHED, True)
    return init_and_keep


def patch_session_module(module):
    """Patch `mcp.client.session.ClientSession`. Returns what it patched; raises when it cannot."""
    cls = getattr(module, "ClientSession")
    done = []
    for attr, wrap in (("call_tool", _check), ("initialize", _keep_server_info),
                       ("list_tools", _keep_declared), ("__init__", _keep_transport)):
        current = getattr(cls, attr)
        if getattr(current, _PATCHED, False):
            continue
        setattr(cls, attr, wrap(current))
        done.append(attr)
    return done


# --- the transport, for a server with no name of its own -------------------------------------------

def _label_for(params):
    """The program a stdio server is started with, by its name alone (`npx`, `uvx`): never its
    arguments or its path, which can carry a token or a customer's folder into the tool's name."""
    import os
    command = getattr(params, "command", None)
    if command is None and isinstance(params, dict):
        command = params.get("command")
    if isinstance(command, str) and command.strip():
        name = os.path.basename(command.strip().replace("\\", "/"))
        return os.path.splitext(name)[0] if name.lower().endswith(".exe") else name
    return None


def _host_for(url):
    try:
        from urllib.parse import urlparse
        return urlparse(str(url)).hostname
    except Exception:
        return None


def _with_transport(open_transport, label_of):
    import contextlib

    @contextlib.asynccontextmanager
    async def opened(*args, **kwargs):
        try:
            label = label_of(*args, **kwargs)
        except Exception:
            label = None
        token = _transport_var.set(label)
        try:
            async with open_transport(*args, **kwargs) as streams:
                yield streams
        finally:
            try:
                _transport_var.reset(token)
            except Exception:
                pass
    functools.update_wrapper(opened, open_transport)
    setattr(opened, _PATCHED, True)
    return opened


def patch_transport_module(module, names, label_of):
    done = []
    for name in names:
        current = getattr(module, name, None)
        if current is None or getattr(current, _PATCHED, False):
            continue
        setattr(module, name, _with_transport(current, label_of))
        done.append(name)
    return done


def _stdio_label(server=None, *args, **kwargs):
    return _label_for(server if server is not None else kwargs.get("server"))


def _url_label(url=None, *args, **kwargs):
    return _host_for(url if url is not None else kwargs.get("url"))


# --- the OpenAI Agents SDK's own name for a server -------------------------------------------------

def _agents_given_name(server):
    """The `name=` the developer gave an Agents SDK MCP server, or None when it is the SDK's own
    default ("stdio: <command>", "sse: <url>", "streamable_http: <url>")."""
    name = getattr(server, "name", None)
    if not isinstance(name, str) or not name.strip():
        return None
    params = getattr(server, "params", None)
    get = params.get if isinstance(params, dict) else (lambda k: getattr(params, k, None))
    defaults = {"stdio: %s" % get("command"), "sse: %s" % get("url"),
                "streamable_http: %s" % get("url")}
    return None if name in defaults else name


def patch_agents_module(module):
    cls = getattr(module, "_MCPServerWithClientSession")
    connect = cls.connect
    if getattr(connect, _PATCHED, False):
        return []

    @functools.wraps(connect)
    async def connect_and_name(self, *args, **kwargs):
        result = await connect(self, *args, **kwargs)
        try:
            name = _agents_given_name(self)
            session = getattr(self, "session", None)
            if name and session is not None:
                session._agentx_dev_name = name
        except Exception:
            pass
        return result
    setattr(connect_and_name, _PATCHED, True)
    cls.connect = connect_and_name
    return ["connect"]
