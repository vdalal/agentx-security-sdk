"""`agentx run <command>`: start an app with AgentX checking and recording its tool calls, with no
change to its code.

    agentx run python app.py
    agentx run python -m my_agent
    agentx run uvicorn app:api

It runs the command as given, with a start-up file first on PYTHONPATH (`_boot/sitecustomize.py`)
that arms `agentx_sdk.instrument()` in every Python process the command starts. It exits with the
command's own exit code; on Linux and macOS the command takes this process's place, so signals reach
it directly. Python started with -I, -S or -E skips that file, and so does a command that
is not Python.
"""
import os
import shutil
import subprocess
import sys

USAGE = """agentx run <command> [its arguments]

Starts the command with AgentX checking and recording the tool calls its Python code makes through
MCP, LangChain, LangGraph, the OpenAI Agents SDK and CrewAI, with no change to the code. For example:

    agentx run python app.py
    agentx run python -m my_agent

The command's Python must have agentx-security-sdk installed. The same in code:
import agentx_sdk.auto as the app's first import.

With an AgentX key, your gateway checks each call against your team's rules too. The key comes from
AGENTX_API_KEY, else from the project's .env (your app has to load it), else from ~/.agentx/credentials,
where `agentx key` saves one; with none of them, agentx run offers to get you a free key."""

_SKIPS = {"-I": "-I (isolated mode)", "-S": "-S (no site)", "-E": "-E (ignores PYTHONPATH)"}


def boot_dir():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "_boot")


def child_env(env=None):
    """The command's environment: `boot_dir()` first on PYTHONPATH, once, and no blank AGENTX_API_KEY,
    the rest as it was. A blank key is no key, but a dotenv loader leaves any name already set alone, so
    passed on it would keep the app's own .env key out and the app would run with none, unsaid."""
    from .envfile import resolve_api_key
    env = dict(os.environ if env is None else env)
    if not resolve_api_key(environ=env):
        env.pop("AGENTX_API_KEY", None)
    boot = boot_dir()
    same = os.path.normcase(os.path.abspath(boot))
    rest = [p for p in env.get("PYTHONPATH", "").split(os.pathsep)
            if p and os.path.normcase(os.path.abspath(p)) != same]
    env["PYTHONPATH"] = os.pathsep.join([boot] + rest)
    env.pop("AGENTX_RUN_SAID", None)
    return env


def _resolved(argv, env):
    """`argv` with its program found on the command's own PATH. On Windows a bare name is looked
    up in the running Python's folder before PATH, and inside a venv that folder is the base
    Python's, so `agentx run python app.py` would start the base Python, not the venv's.
    Found as PowerShell finds it: the first PATH folder holding a match, in PATHEXT order inside
    it, so a .bat or .cmd shim early on PATH (pyenv-win's) is the one taken; `_batch_refusal`
    decides whether it may be started. On Windows PATH only (shutil.which, and cmd.exe, also look
    in the current folder first), and None when PATH has no match: a bare name handed to Windows
    would be looked for in the running Python's folder and the current folder."""
    path = env.get("PATH")
    if os.name != "nt" or os.path.dirname(argv[0]):
        found = shutil.which(argv[0], path=path)
        return [found] + list(argv[1:]) if found else list(argv)
    exts = [e.lower() for e in (env.get("PATHEXT") or os.environ.get("PATHEXT")
                                or ".COM;.EXE;.BAT;.CMD").split(os.pathsep) if e]
    ext = os.path.splitext(argv[0])[1].lower()
    for folder in (path or "").split(os.pathsep):
        if not folder:
            continue
        for e in ([""] if ext in exts else exts):
            candidate = os.path.join(folder, argv[0] + e)
            if os.path.isfile(candidate):
                return [candidate] + list(argv[1:])
    return None


_BATCH = (".bat", ".cmd")
# What cmd.exe reads as its own in a .bat or .cmd file's arguments.
_CMD_SPECIAL = set('&|<>^%"')


def _batch_refusal(argv):
    """Why `argv` is not started, when it is a .bat or .cmd shim and cmd.exe would read some of
    its arguments as its own; None otherwise."""
    if os.name != "nt" or os.path.splitext(argv[0])[1].lower() not in _BATCH:
        return None
    if not any(_CMD_SPECIAL & set(a) for a in argv[1:]):
        return None
    return ("agentx run: did not start '%s'. It is a batch file, which Windows runs through "
            "cmd.exe, and cmd.exe would read a special character in your arguments (& | < > ^ %% "
            "or \") as its own. Give the full path of the program it starts instead (for a "
            "Python shim, the python.exe it runs)." % argv[0])


def _interactive():
    """A person is at a terminal to answer: both stdin and stderr are one."""
    try:
        return sys.stdin.isatty() and sys.stderr.isatty()
    except Exception:
        return False


def _flush():
    """What this process wrote, out before exec replaces it, if it has anywhere to write."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except Exception:
            pass


def _default_signals():
    """What a command started from a shell has and this Python changed: CPython ignores SIGPIPE
    and SIGXFSZ, and an ignored signal stays ignored across exec (Popen resets them; exec does
    not). Set right before exec; returns what to put back if exec fails."""
    import signal
    saved = []
    for name in ("SIGPIPE", "SIGXFSZ"):
        if hasattr(signal, name):
            try:
                sig = getattr(signal, name)
                saved.append((sig, signal.signal(sig, signal.SIG_DFL)))
            except Exception:
                pass
    return saved


def _put_back(saved):
    import signal
    for sig, handler in saved:
        try:
            signal.signal(sig, handler)
        except Exception:
            pass


def _skipping_flag(argv):
    """The first Python flag in `argv` that skips the start-up file, before the script or -m."""
    if not argv or "python" not in os.path.basename(argv[0]).lower() and \
            os.path.basename(argv[0]).lower() not in ("py", "py.exe"):
        return None
    for arg in argv[1:]:
        if not arg.startswith("-") or arg in ("-m", "-c"):
            return None
        for flag, words in _SKIPS.items():
            if arg == flag or (len(arg) > 2 and not arg.startswith("--") and flag[1] in arg[1:]):
                return words
    return None


def _project_venv():
    """True when this agentx runs from a virtual environment that lives in the project being run
    (the folder holding it is the current folder or one above it): its Python has the agent's
    packages. A tool's own environment (pipx, `uv tool`) lives elsewhere, and its Python does not."""
    if sys.prefix == sys.base_prefix:
        return False
    try:
        home = os.path.normcase(os.path.abspath(os.path.dirname(sys.prefix)))
        here = os.path.normcase(os.path.abspath(os.getcwd()))
        return here == home or here.startswith(home.rstrip(os.sep) + os.sep)
    except Exception:
        return False


def main(argv):
    if argv[:1] == ["--"]:
        argv = argv[1:]
    # CI mode's flags come before the command (run_ci.py); without one, nothing below changes.
    from . import run_ci
    ci, argv = run_ci.parse(argv)
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        print("")
        print(run_ci.USAGE)
        return 0 if argv else 2
    flag = _skipping_flag(argv)
    if flag:
        print("agentx run: %s skips the start-up file, so AgentX does not start in this command."
              % flag, file=sys.stderr)
    env = child_env()
    found = _resolved(argv, env)
    if found is None:
        print("agentx run: no command named '%s' was found on PATH." % argv[0], file=sys.stderr)
        from .decorators import python_launcher
        if argv[0].lower() in ("python", "python3") and _project_venv():
            # This agentx runs from a virtual environment that is not activated: its Python is
            # the one with the agent's packages, and `py` would start another. Name that one.
            activate = os.path.join(sys.prefix, "Scripts" if os.name == "nt" else "bin",
                                    "activate")
            print("This agentx is in a virtual environment that is not activated. Activate it "
                  "(%s), or run:" % activate, file=sys.stderr)
            print("  agentx run %s %s" % (subprocess.list2cmdline([sys.executable]),
                                          subprocess.list2cmdline(argv[1:])), file=sys.stderr)
        # Windows with only the Python launcher: name the command that works here.
        elif argv[0].lower() in ("python", "python3") and python_launcher() == "py":
            # Quoted as Windows parses it, so "my agent.py" stays one argument when pasted.
            print("On Windows, try: agentx run py %s" % subprocess.list2cmdline(argv[1:]),
                  file=sys.stderr)
        # Windows looks in the current folder too; this lookup does not, on purpose. When the
        # program is here, say how to run it from here.
        elif os.name == "nt" and not os.path.dirname(argv[0]) and any(
                os.path.isfile(argv[0] + ext) for ext in
                [""] + (os.environ.get("PATHEXT") or ".COM;.EXE;.BAT;.CMD").split(";")):
            # A Python script is not a program Windows starts: it is run by a Python.
            if argv[0].lower().endswith((".py", ".pyw")):
                print("It is in this folder: agentx run %s %s"
                      % (python_launcher() or "python", subprocess.list2cmdline(argv)),
                      file=sys.stderr)
            else:
                print("It is in this folder: agentx run .\\%s"
                      % subprocess.list2cmdline(argv), file=sys.stderr)
        return 127
    argv = found
    refusal = _batch_refusal(argv)
    if refusal:
        print(refusal, file=sys.stderr)
        return 126
    # No key in the environment: the saved one, else the offer of a free one (key_step.py). Here,
    # once the command is known to start, so a mistyped command is not met with a key question.
    from .key_step import key_for_run
    env.update(key_for_run(os.environ, _interactive()))
    if ci.on:
        # Started as a child and waited for, so the run's catches can be counted when it ends.
        return run_ci.run(argv, env, ci)
    if os.name != "nt":
        # The command takes this process's place, so a stop signal (kill, docker stop, a
        # supervisor's restart) reaches it and its exit code, or the signal, is its own.
        _flush()
        saved = _default_signals()
        try:
            os.execvpe(argv[0], argv, env)
        except FileNotFoundError:
            _put_back(saved)
            print("agentx run: no command named '%s' was found." % argv[0], file=sys.stderr)
            return 127
        except OSError as exc:
            _put_back(saved)
            print("agentx run: could not start '%s' (%s)." % (argv[0], exc), file=sys.stderr)
            return 126
    try:
        child = subprocess.Popen(argv, env=env)
    except FileNotFoundError:
        print("agentx run: no command named '%s' was found." % argv[0], file=sys.stderr)
        return 127
    except OSError as exc:
        print("agentx run: could not start '%s' (%s)." % (argv[0], exc), file=sys.stderr)
        return 126
    while True:
        try:
            return child.wait()
        except KeyboardInterrupt:
            # The command got the same Ctrl+C: let it finish on its own terms.
            continue
