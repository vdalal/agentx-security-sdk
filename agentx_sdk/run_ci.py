"""`agentx run`'s CI mode: run the command, then fail the job when its agent broke a rule.

    agentx run --fail-on-catch python app.py              any catch fails the job
    agentx run --fail-on-catch=stopped python app.py      only calls stopped, or that would have been
    agentx run --fail-on-catch --evidence out/ python app.py

The flags come before the command. With one, `agentx run` starts the command as a child and waits for
it (without one it still takes the command's place on Linux and macOS, exactly as before): it gives
the command a run id (AGENTX_RUN_ID), which every process of the command writes on each row of the
record, so this run counts its own catches and never an earlier run's in the same folder. When the
command ends it prints one line ("N calls broke a rule in this run"), saves the evidence file if asked
(`agentx evidence --export`), and exits:
  - with the command's own exit code when that is not 0: the job fails as it would have anyway;
  - ended by a signal, the same way: this process ends with that signal;
  - else 1 when the run caught something, 0 when it did not.
A stop sent to this process alone (a cancelled job, a timeout's SIGTERM, a SIGHUP) is passed to the
command. So is SIGINT, unless a person is at the terminal, which has already sent Ctrl+C to the whole
group.
"""
import os
import signal
import subprocess
import sys
import uuid

# A call that ran with its key's gateway unreachable: the built-in checks screened it, the gateway's
# own rules never ran (db's `gateway_unreachable` column), counted here under this name.
GATEWAY_UNREACHABLE = "GATEWAY_UNREACHABLE"
# What counts as a catch: a call stopped, one that would have been (watching), one held for a person,
# one AgentX could not check and so did not run (it fails closed, so the job does too), and one the
# gateway's rules never saw because the gateway could not be reached.
CATCH_STATUSES = ("CHALLENGED", "WOULD_BLOCK", "HELD", "REFUSED", GATEWAY_UNREACHABLE)
# `--fail-on-catch=stopped`: only calls stopped, or that would have been.
STOPPED_STATUSES = ("CHALLENGED", "WOULD_BLOCK")

USAGE = """CI mode, flags before the command:
    --fail-on-catch           exit 1 when the run caught anything: a call stopped, one that would
                              have been (watching), one held for a person, or one that could not
                              be checked; and when no call was recorded at all
    --fail-on-catch=stopped   exit 1 only for calls stopped, or that would have been; and when no
                              call was recorded at all
    --allow-no-calls          a run that recorded no call passes (an agent that makes none)
    --evidence FOLDER         then save the evidence file there (agentx evidence --export)
The command's own non-zero exit code, or the signal that ended it, always wins."""

# A run that recorded no call, under --fail-on-catch: unknown, not clean, so the job fails and the line
# says where the record may have gone, and names --allow-no-calls for an agent that makes no call.
NO_CALLS_FAILS = ("agentx run: no call was recorded in this run, so nothing was checked, and the job "
                  "fails. The agent may have made no tool call, written its record in another folder "
                  "(set AGENTX_LEDGER_PATH to an absolute path in the environment agentx run starts "
                  "with, not only in .env), or used an agentx-security-sdk older "
                  "than 0.6.4, which does not mark calls with the run. If it makes no tool call, add "
                  "--allow-no-calls.")


class Options:
    def __init__(self, fail_on=None, evidence=None, allow_no_calls=False):
        self.fail_on = fail_on          # None, "any" or "stopped"
        self.evidence = evidence        # a folder, or None
        self.allow_no_calls = allow_no_calls  # a run that recorded no call passes

    @property
    def on(self):
        return bool(self.fail_on or self.evidence)


def parse(argv):
    """(Options, the command): the CI flags read from the front of `argv`, up to the command."""
    opts = Options()
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--fail-on-catch":
            opts.fail_on = "any"
        elif a == "--fail-on-catch=stopped":
            opts.fail_on = "stopped"
        elif a == "--allow-no-calls":
            opts.allow_no_calls = True
        elif a == "--evidence" and i + 1 < len(argv):
            opts.evidence = argv[i + 1]
            i += 1
        elif a.startswith("--evidence="):
            opts.evidence = a.split("=", 1)[1]
        else:
            break
        i += 1
    return opts, argv[i:]


def ledger_path(env, cwd=None):
    """The record the command writes, resolved as its processes resolve it (db.DB_PATH): the
    environment's AGENTX_LEDGER_PATH, else .agentx.db in the folder it starts in."""
    path = (env.get("AGENTX_LEDGER_PATH") or "").strip() or ".agentx.db"
    return os.path.abspath(os.path.join(cwd or os.getcwd(), path))


def count(path, run_id):
    """{status: calls} this run recorded, or None when the record cannot be read (db.count_run)."""
    from . import db
    return db.count_run(path, run_id, GATEWAY_UNREACHABLE)


def no_calls(counts, opts):
    """A run that recorded no call, under --fail-on-catch without --allow-no-calls: it fails, as unknown."""
    return bool(opts.fail_on) and not opts.allow_no_calls and counts == {}


def _calls(n):
    return "1 call" if n == 1 else "%d calls" % n


def summary(counts):
    """The one line at the end: what broke a rule in this run, and what could not be checked."""
    if counts is None:
        return "agentx run: the record of this run could not be read, so its catches are not known."
    if not counts:
        return "agentx run: no call was recorded in this run."
    broke = sum(counts.get(s, 0) for s in ("CHALLENGED", "WOULD_BLOCK", "HELD"))
    parts = []
    if counts.get("CHALLENGED"):
        parts.append("%d stopped" % counts["CHALLENGED"])
    if counts.get("WOULD_BLOCK"):
        parts.append("%d would have been stopped" % counts["WOULD_BLOCK"])
    if counts.get("HELD"):
        parts.append("%d held for a person" % counts["HELD"])
    unreachable = counts.get(GATEWAY_UNREACHABLE, 0)
    # "No call broke a rule" is said only of calls the gateway checked (Node's words).
    line = ("agentx run: %s broke a rule in this run: %s." % (_calls(broke), ", ".join(parts))
            if broke else "agentx run: no call your gateway checked broke a rule in this run." if unreachable
            else "agentx run: no call broke a rule in this run.")
    if counts.get("REFUSED"):
        line += " %s could not be checked, so %s not run." % (
            _calls(counts["REFUSED"]), "it was" if counts["REFUSED"] == 1 else "they were")
    if unreachable:
        from . import db
        line += " " + db.gateway_unreachable_line(unreachable)   # audit's and the evidence file's words
    return line


def caught(counts, fail_on):
    """Whether this run fails the job: any catch, or only stopped ones; an unreadable record fails."""
    if counts is None:
        return True
    statuses = STOPPED_STATUSES if fail_on == "stopped" else CATCH_STATUSES
    return any(counts.get(s, 0) for s in statuses)


def _interactive():
    try:
        return sys.stdin.isatty() and sys.stderr.isatty()
    except Exception:
        return False


def spawn_and_wait(argv, env):
    """(exit code, signal number or None) for the command, started as a child. Stops sent to this
    process are passed on; SIGINT only when no person is at the terminal (a terminal's Ctrl+C has
    already reached the whole group, and a second one reads as "force quit")."""
    child = subprocess.Popen(argv, env=env)
    names = ["SIGTERM", "SIGHUP"] + ([] if _interactive() else ["SIGINT"])
    saved = {}

    def forward(signum, _frame):
        try:
            child.send_signal(signum)
        except Exception:
            pass

    for name in names:
        num = getattr(signal, name, None)
        if num is None:
            continue
        try:
            saved[num] = signal.signal(num, forward)
        except (ValueError, OSError):
            pass
    try:
        while True:
            try:
                code = child.wait()
                break
            except KeyboardInterrupt:
                # The command got the same Ctrl+C from the terminal: let it finish on its own terms.
                continue
    finally:
        for num, old in saved.items():
            try:
                signal.signal(num, old)
            except (ValueError, OSError):
                pass
    # On Linux and macOS a command ended by a signal has a negative code: the signal's number.
    return (code, -code) if code < 0 else (code, None)


def end_like(signum):
    """End this process with the signal that ended the command, so a supervisor sees what happened.
    Returns the conventional code (128 + n) if this process survives it."""
    try:
        signal.signal(signum, signal.SIG_DFL)
        sys.stdout.flush()
        sys.stderr.flush()
        os.kill(os.getpid(), signum)
    except Exception:
        pass
    return 128 + signum


def _export_evidence(folder, env):
    """`agentx evidence --export FOLDER`, as the command's own environment sees the record. The
    folder is made first: a CI job names one that does not exist yet."""
    try:
        os.makedirs(folder, exist_ok=True)
        out = subprocess.run([sys.executable, "-c", "from agentx_sdk.cli import main; main()",
                              "evidence", "--export", folder], env=env)
        return out.returncode == 0
    except Exception:
        return False


def run(argv, env, opts, say=None):
    """Start the command in CI mode, then count, say and exit as the module docstring says."""
    say = say or (lambda line: print(line, file=sys.stderr))
    env = dict(env)
    run_id = uuid.uuid4().hex
    env["AGENTX_RUN_ID"] = run_id
    try:
        code, signum = spawn_and_wait(argv, env)
    except FileNotFoundError:
        say("agentx run: no command named '%s' was found." % argv[0])
        return 127
    except OSError as exc:
        say("agentx run: could not start '%s' (%s)." % (argv[0], exc))
        return 126
    if signum is not None:
        return end_like(signum)
    counts = count(ledger_path(env), run_id)
    # A command that failed on its own fails the job anyway: its line is the plain summary, never
    # advice to add --allow-no-calls, which would change nothing.
    empty = code == 0 and no_calls(counts, opts)
    say(NO_CALLS_FAILS if empty else summary(counts))
    if opts.evidence:
        if _export_evidence(opts.evidence, env):
            say("agentx run: the evidence file is in %s." % os.path.abspath(opts.evidence))
        else:
            say("agentx run: the evidence file could not be saved in %s." % opts.evidence)
    if code != 0:
        return code
    return 1 if empty or (opts.fail_on and caught(counts, opts.fail_on)) else 0
