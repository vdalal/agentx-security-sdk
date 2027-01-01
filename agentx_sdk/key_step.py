"""`agentx run`'s one-minute key step, the terminal half (the Node `agentx run` has the same step).

When `agentx run` finds no key, it asks whether to get a free one. Only on a yes does it reach the
website: it sends the SHA-256 of a secret it keeps, prints the link the site returns, and asks every
few seconds until the person has signed up in the browser; then it collects the key, which only this
secret opens. The key is never printed. After a second yes it is saved in a per-user credentials file
outside any project (~/.agentx/credentials, readable only by the user, as gh and the AWS CLI keep
theirs), which only `agentx run` reads, and only when neither the environment nor the project's .env
sets AGENTX_API_KEY: a key there always wins. The decorator outside `agentx run` never reads it.

Every line after the question comes from the site's reply, so this and the Node `agentx run` print the
same words. The few lines that come before anything is fetched are held equal to the Node ones by a
test.
"""
import hashlib
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request

from .envfile import DEFAULT_GATEWAY_URL, resolve_api_key

# www, never the bare domain: that answers 307 to www, and urllib does not follow a 307 on a POST, so every
# key step would end at "HTTP 307" (pulse.py says the same of its own address).
SITE_URL = "https://www.agentx-core.com"

# ---- The words that come before anything is fetched (the Node run has the same) --------------------

KEY_QUESTION = ("No AgentX key, so nothing is stopped and your team's rules aren't checked. "
                "Get a free key now, in about a minute? [Y/n] ")
KEY_COMMAND = "agentx key"
USING_SAVED_KEY = ("agentx run: using your AgentX key from ~/.agentx/credentials. Calls that break a "
                   "rule are now stopped. To only watch, set AGENTX_POSTURE=audit; a key already set to "
                   "enforce also needs setting to watch at agentx-core.com/app.")
# The same, when AGENTX_POSTURE already says to watch: calls are then recorded, not stopped, except on
# a key the gateway already keeps at enforce (its first call without AGENTX_POSTURE=audit sets that).
USING_SAVED_KEY_WATCHING = ("agentx run: using your AgentX key from ~/.agentx/credentials. "
                            "AGENTX_POSTURE says to watch, so calls that break a rule are recorded, "
                            "not stopped, unless this key is already set to enforce (change that at "
                            "agentx-core.com/app).")
# When AGENTX_API_KEY is set but blank and the project's .env has a key: `agentx run` drops the blank one
# (run.child_env), which may have been set on purpose to run with no key, so it is never done unsaid.
BLANK_KEY_IGNORED = ("agentx run: AGENTX_API_KEY is set but blank, so it is ignored. If your app loads the "
                     "project's .env, the key there is used: calls go to your gateway, and those that break "
                     "a rule are stopped. To run with no key, take it out of .env.")
BLANK_KEY_IGNORED_WATCHING = ("agentx run: AGENTX_API_KEY is set but blank, so it is ignored. If your app "
                              "loads the project's .env, the key there is used: calls go to your gateway, "
                              "and those that break a rule are recorded, not stopped, unless that key is "
                              "already set to enforce. To run with no key, take it out of .env.")
# Either line's end, in place of its full stop, when a key is saved too: with the .env's gone, `agentx run`
# would use that one.
KEY_SAVED_TOO = " and move ~/.agentx/credentials, which has a saved key too."
# The question when the built-in checks already stop calls here with no key (AGENTX_POSTURE=enforce):
# "nothing is stopped" would be false. Python only: the Node run checks nothing without a key.
KEY_QUESTION_ENFORCING = ("No AgentX key, so your team's rules aren't checked. "
                          "Get a free key now, in about a minute? [Y/n] ")


def _posture_set_to(env):
    """"audit", "enforce", or None when AGENTX_POSTURE is unset; any unknown value reads as enforce."""
    from .decorators import posture_word
    value = posture_word(env.get("AGENTX_POSTURE"))
    if not value:
        return None
    return value if value in ("audit", "enforce") else "enforce"


def using_saved_key_line(env, key="", instead_of_env=""):
    """The line `agentx run` says when it hands its command the saved key, true to the posture, and which key.
    `instead_of_env`: the address it goes to when the project's .env names another. Unsaid, a person whose own gateway
    is in the .env read that calls are stopped while they went to an address where nothing answered."""
    line = USING_SAVED_KEY_WATCHING if _posture_set_to(env) == "audit" else USING_SAVED_KEY
    # What this run does, not where the key ends up: an app that loads its .env with override on takes that address.
    goes = (" This run gives your app %s, not the gateway in your project's .env. To use another gateway, set "
            "AGENTX_GATEWAY_URL in this shell." % instead_of_env if instead_of_env else "")
    return line.replace("credentials.", "credentials%s.%s" % (key_ending(key), goes), 1)


# Said when a key is already set, which `agentx run` uses and does not ask about: unsaid, a person with two keys
# could not tell which one a held call was on, or where to sign in.
SAVED_KEY_NOT_USED = " The key saved in ~/.agentx/credentials is not used."


def _another_key_saved(key, home=None):
    """Whether the saved key is another one than `key`: the same key copied into the shell or .env is in use."""
    saved = read_credentials(home)
    return bool(saved) and saved[0] != (key or "").strip()


def key_in_shell_line(key, home=None):
    return ("agentx run: using the AgentX key set in this shell%s." % key_ending(key)
            + (SAVED_KEY_NOT_USED if _another_key_saved(key, home) else ""))


def key_in_dotenv_line(key, home=None):
    """"If": only the app's own loader puts it in force (`agentx run` hands a .env's key to nobody)."""
    return ("agentx run: your project's .env sets an AgentX key%s. Your app uses it if it loads that file."
            % key_ending(key) + (SAVED_KEY_NOT_USED if _another_key_saved(key, home) else ""))


def blank_key_line(env, home=None):
    """The line for a blank key dropped in favour of the project's .env, true to the posture the app will
    have: the shell's AGENTX_POSTURE when it is set at all, since a dotenv loader leaves it alone, else the
    .env's own."""
    posture = env["AGENTX_POSTURE"] if "AGENTX_POSTURE" in env else _project_env_value("AGENTX_POSTURE")
    watching = _posture_set_to({"AGENTX_POSTURE": posture}) == "audit"
    line = BLANK_KEY_IGNORED_WATCHING if watching else BLANK_KEY_IGNORED
    return line[:-1] + KEY_SAVED_TOO if read_credentials(home) else line


def key_question(env):
    """The question before anything is sent, true to what the built-in checks do here with no key."""
    return KEY_QUESTION_ENFORCING if _posture_set_to(env) == "enforce" else KEY_QUESTION


def declined_line(key_command=KEY_COMMAND):
    """After a "no": run will not ask again, and the way back (each language names its own command)."""
    return "agentx run will not ask again. To get a key later: %s" % key_command


def unreachable_line(why):
    return ("agentx run: could not reach the AgentX website for a key (%s), so this run goes on "
            "without one." % why)


def approved_by_question(masked):
    """Asked before any key is made. Anyone who saw the pairing code can approve it with their own
    address, and the key would then file this person's calls under theirs: the masked address (the
    site's `approved_by`, v***@gmail.com) is how the person at the terminal tells. It asks about the address, not
    "Is that you?", which read as proving who you are. Default no."""
    return "This link was approved with the email address %s. Is that your address? [y/N] " % masked


# Asked once more after Enter alone, which is no answer: a no throws the approval away, and the person has to
# do the browser part again. A second Enter is a no.
APPROVED_BY_AGAIN = "Please type y or n. Is that your address? [y/N] "


def not_you_run_line(key_command):
    """After anything but a yes to that question, from `agentx run`: the pairing is dropped and no key is made.
    What they answered comes first: a person who only pressed Enter must not read that a stranger approved it."""
    return ("You didn't answer yes, so no key was made and this run goes on without one. If it wasn't you who "
            "approved the link, someone else saw the code. For a new link, run %s, and keep the code it shows to "
            "yourself." % key_command)


def not_you_key_line(key_command):
    """The same from `agentx key`."""
    return ("You didn't answer yes, so no key was made. If it wasn't you who approved the link, someone else saw "
            "the code. For a new link, run %s again, and keep the code it shows to yourself." % key_command)


# The site's reply did not say who approved: no key is made (it fails closed).
NO_APPROVER = "The site did not say who approved this link, so no key was made."


def could_not_save_line(why):
    """A save that failed, after the key was made: the save question is asked again, so it is not lost (an
    email can get only three keys a day)."""
    return ("Could not save the key to ~/.agentx/credentials (%s). You still have it here: fix that, then "
            "answer yes to try again." % why)


def unreachable_key_command_line(why):
    """The key command's: it has no run to go on with."""
    return ("agentx key: could not reach the AgentX website for a key (%s). Try again in a minute."
            % why)


# ---- The credentials file -------------------------------------------------------------------------

def agentx_home(home=None):
    return os.path.join(home or os.path.expanduser("~"), ".agentx")


def credentials_path(home=None):
    return os.path.join(agentx_home(home), "credentials")


def _decline_file(home=None):
    return os.path.join(agentx_home(home), "key-step-declined")


def read_credentials(home=None):
    """(key, gateway_url) saved for `agentx run`, or None when there is no file, no key in it, or it is not
    UTF-8 (Windows PowerShell's `>` writes UTF-16): the command still starts."""
    try:
        # -sig: Windows PowerShell's Out-File puts a byte-order mark first, which hid a key on line 1.
        with open(credentials_path(home), encoding="utf-8-sig") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        return None
    values = {}
    for line in text.splitlines():
        name, sep, value = line.partition("=")
        if sep and name.strip().isupper():
            values[name.strip()] = value.strip()
    key = values.get("AGENTX_API_KEY", "").strip()
    return (key, values.get("AGENTX_GATEWAY_URL", "").strip()) if key else None


def key_ending(key):
    """", ending 1a2b": enough to tell two keys apart, as /app does, or "" for one too short to show any of."""
    key = (key or "").strip()
    return ", ending %s" % key[-4:] if len(key) >= 16 else ""


class SavedKeyEnv(dict):
    """The project's `.env` with the saved key and its address put in: what an `agentx` command reads when
    that key is the one it uses. `instead_of_env`: the address the key goes to, when the .env names another gateway
    (the command says so), else ""."""
    instead_of_env = ""


def _one_name(url):
    """A gateway address to compare: this machine has two names, and Python and Node each default to another."""
    return url.lower().replace("://localhost", "://127.0.0.1", 1)


def _instead_of_env(saved_address, theirs, environ):
    """The address the saved key goes to when `theirs`, the project's .env's, is another gateway; else "". The shell's
    own address is the person's choice, so nothing is said of it."""
    theirs, used = str(theirs or "").strip().rstrip("/"), saved_address.rstrip("/") or DEFAULT_GATEWAY_URL
    if theirs and _one_name(theirs) != _one_name(used) and not (environ.get("AGENTX_GATEWAY_URL") or "").strip():
        return used
    return ""


def goes_to_sentence(address):
    return " It goes to %s, not to the gateway in your project's .env." % address


def with_saved_key(env, home=None, environ=None):
    """The settings an `agentx` command reads: `env` (the project's `.env`), and the key `agentx run` saved when
    neither the shell nor `env` sets a key. A command that said "No AGENTX_API_KEY" right after `agentx run` had
    used one sent the person looking for a key they already had.

    🔴 COMMANDS ONLY. An agent's own process never reads the saved key: a key turns blocking on, so a file in the
    home folder would change what an agent started without `agentx run` does.

    🔴 THE KEY TRAVELS WITH ITS OWN ADDRESS. The address is the one saved beside it, or the shell's
    AGENTX_GATEWAY_URL, never one from `env`: anyone can put an address in a project's `.env`, and the next command
    run there would hand them the key. An admin key anywhere means a gateway of one's own, so nothing is added."""
    environ = os.environ if environ is None else environ

    def named(name):
        return bool((environ.get(name) or "").strip() or str(env.get(name) or "").strip())
    if named("AGENTX_API_KEY") or named("AGENTX_ADMIN_KEY"):
        return env
    saved = read_credentials(home)
    if not saved:
        return env
    out = SavedKeyEnv(env)
    out["AGENTX_API_KEY"], out["AGENTX_GATEWAY_URL"] = saved
    out.instead_of_env = _instead_of_env(saved[1], env.get("AGENTX_GATEWAY_URL"), environ)
    return out


def using_saved_key_command_line(key, instead_of_env=""):
    """Said by an `agentx` command that sends the saved key, as `agentx run` says it. `instead_of_env`: the address it
    goes to when the project's .env names another. Unsaid, `agentx status` reported on a gateway the person had not
    chosen here, and a push went to it."""
    return ("Using your AgentX key from ~/.agentx/credentials%s." % key_ending(key)
            + (goes_to_sentence(instead_of_env) if instead_of_env else ""))


def saved_key_reaches_line(gateway_url, rules=False):
    """Said after rules or a tool list went to a gateway with the saved key: "From now on that gateway holds an agent's
    call" is true only of an agent that sends its calls there, and only `agentx run` hands one this key. Whether the key
    is also set where another agent runs is not known here, so it says what that takes, not that it is missing. The
    address is the one used, which the shell can have named. `rules`: the hook of Claude Code and Codex takes those."""
    return ("⚠️  This command used your saved key. An agent you start with agentx run uses it too. One you start another "
            "way reaches that gateway only with AGENTX_API_KEY and AGENTX_GATEWAY_URL=%s set where it runs (the key is in "
            "~/.agentx/credentials).%s" % (gateway_url, " Claude Code and Codex need both too, to take its rules."
                                           if rules else ""))


def with_key_lines(text, key, gateway_url):
    """The file's text with the key and address set: each replaced where it is, else added."""
    want = {"AGENTX_API_KEY": key, "AGENTX_GATEWAY_URL": gateway_url}
    seen = set()
    lines = []
    for line in text.splitlines():
        name = line.split("=", 1)[0].strip()
        if "=" in line and name in want:
            seen.add(name)
            lines.append("%s=%s" % (name, want[name]))
        else:
            lines.append(line)
    while lines and lines[-1] == "":
        lines.pop()
    lines += ["%s=%s" % (n, v) for n, v in want.items() if n not in seen]
    return "\n".join(lines) + "\n"


def save_credentials(key, gateway_url, home=None):
    """Saves the key for `agentx run`, readable only by this user (the folder 0700, the file 0600). Written
    beside the file and then moved over it, so a save that fails (a full disk) keeps the older key."""
    folder = agentx_home(home)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.realpath(credentials_path(home))      # a linked file stays a link
    beside = "%s.%s.tmp" % (path, secrets.token_hex(6))
    try:
        with open(path, encoding="utf-8-sig") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError):
        text = ""                        # none, or not one read_credentials could use: written anew
    try:
        fd = os.open(beside, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(with_key_lines(text, key, gateway_url))
        os.replace(beside, path)
    except BaseException:
        try:
            os.remove(beside)                            # it can hold the key
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass  # Windows keeps a user's profile folder to that user already


# ---- Whether to offer the step --------------------------------------------------------------------

def offers_key_step(env, interactive, home=None):
    """`agentx run` offers the step: no key, no saved key, a person at a terminal, not CI, never declined."""
    if resolve_api_key(environ=env):
        return False
    if read_credentials(home):
        return False
    if not interactive:
        return False
    ci = (env.get("CI") or "").strip()
    if ci and ci != "false":
        return False
    return not os.path.exists(_decline_file(home))


def _remember_decline(home):
    try:
        os.makedirs(agentx_home(home), mode=0o700, exist_ok=True)
        with open(_decline_file(home), "w", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    except OSError:
        pass  # not remembered: asked again next time


def _forget_decline(home):
    try:
        os.remove(_decline_file(home))
    except OSError:
        pass


# ---- The step -------------------------------------------------------------------------------------

def _drop_typed_ahead(stdin):
    """Throw away what was typed at the terminal before a question is asked. The terminal keeps it, and it was
    then taken as the answer: an Enter left over from pasting the command said no to "Is that you?" minutes later,
    before the person could answer. Never raises, and never touches a pipe."""
    try:
        if not stdin.isatty():
            return
        if os.name == "nt":
            import ctypes
            import msvcrt
            handle = ctypes.c_void_p(msvcrt.get_osfhandle(stdin.fileno()))
            ctypes.windll.kernel32.FlushConsoleInputBuffer(handle)
        else:
            import termios
            termios.tcflush(stdin.fileno(), termios.TCIFLUSH)
    except Exception:
        pass  # the question is still asked


def terminal_ask(question):
    """A question on the terminal (stderr, so the app's stdout stays its own); None when there is no
    answer (Ctrl+C, stdin closed). Only what is typed after it counts."""
    _drop_typed_ahead(sys.stdin)
    try:
        sys.stderr.write(question)
        sys.stderr.flush()
        line = sys.stdin.readline()
    except (KeyboardInterrupt, EOFError):
        sys.stderr.write("\n")
        return None
    return None if line == "" else line.rstrip("\r\n")


def _say(line):
    try:
        print(line, file=sys.stderr)
    except Exception:
        pass


def _yes(answer):
    return answer is not None and answer.strip().lower() in ("", "y", "yes")


def _post(site, route, body, opener=None):
    req = urllib.request.Request(site + route, data=json.dumps(body).encode("utf-8"),
                                 headers={"content-type": "application/json"}, method="POST")
    try:
        res = (opener or urllib.request.urlopen)(req, timeout=15)
        status, raw = res.status, res.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        data = json.loads(raw.decode("utf-8")) if raw else {}
    except ValueError:
        data = {}
    return status, data if isinstance(data, dict) else {}


def key_step(env, home=None, from_run=True, ask=terminal_ask, say=_say, opener=None, sleep=time.sleep,
             clock=time.time):
    """The step. `from_run`: asked by `agentx run` (a "no" is remembered, and said); else `agentx key`
    (asked on purpose, so no question first). Returns (key, gateway_url) for this run, or None. Never
    raises: a run goes on without a key whatever happens here."""
    try:
        return _key_step(env, home, from_run, ask, say, opener, sleep, clock)
    except KeyboardInterrupt:
        return None
    except Exception as exc:
        say((unreachable_line if from_run else unreachable_key_command_line)(
            str(exc) or type(exc).__name__))
        return None


def _key_step(env, home, from_run, ask, say, opener, sleep, clock):
    if from_run:
        answer = ask(key_question(env))
        if not _yes(answer):
            if answer is not None:
                _remember_decline(home)
                say(declined_line())
            return None
    _forget_decline(home)
    # The key command has no run to go on with: its own lines where the run's would say "this run".
    after = "" if from_run else "_key_command"
    unreachable = unreachable_line if from_run else unreachable_key_command_line
    site = ((env.get("AGENTX_SITE_URL") or "").strip() or SITE_URL).rstrip("/")
    secret = secrets.token_urlsafe(32)
    status, started = _post(site, "/api/cli-pair", {
        "secret_sha256": hashlib.sha256(secret.encode("utf-8")).hexdigest(), "client": "python"}, opener)
    if status != 200 or not isinstance(started.get("code"), str):
        say(unreachable(started.get("error") if isinstance(started.get("error"), str)
                             else "HTTP %s" % status))
        return None
    words = started.get("say") if isinstance(started.get("say"), dict) else {}

    def line(k):
        if isinstance(words.get(k), str) and words[k]:
            say(words[k])

    line("link")
    line("code")
    line("waiting")
    interval = max(1.0, float(started.get("interval") or 3))
    deadline = clock() + float(started.get("expires_in") or 600)
    while clock() < deadline:
        sleep(interval)
        try:
            status, polled = _post(site, "/api/cli-pair/poll",
                                   {"code": started["code"], "secret": secret}, opener)
        except (urllib.error.URLError, OSError):
            continue  # a dropped request: ask again on the next tick
        state = polled.get("status")
        if state == "pending" or status == 429:
            continue
        if state == "approved":
            # Who approved, before any key exists: anyone who saw the code could have. A no (or no
            # answer) drops the pairing with nothing minted, so none of the owner's keys for the day is spent.
            by = polled.get("approved_by")
            by = by.strip() if isinstance(by, str) else ""
            answer = ask(approved_by_question(by)) if by else None
            if answer is not None and not answer.strip():
                answer = ask(APPROVED_BY_AGAIN)
            if (answer or "").strip().lower() not in ("y", "yes"):
                try:
                    _post(site, "/api/cli-pair/poll",
                          {"code": started["code"], "secret": secret, "decline": True}, opener)
                except (urllib.error.URLError, OSError):
                    pass  # it expires on its own in minutes
                say((not_you_run_line if from_run else not_you_key_line)(KEY_COMMAND) if by
                    else NO_APPROVER)
                return None
            # As the poll does: a busy reply or a dropped request is asked again until the link's
            # deadline. A retry after a reply that was lost gets "gone", so it can never make two keys.
            confirmed = None
            while clock() < deadline:
                try:
                    confirmed = _post(site, "/api/cli-pair/poll",
                                      {"code": started["code"], "secret": secret, "confirm": True}, opener)
                except (urllib.error.URLError, OSError):
                    confirmed = None
                if confirmed and confirmed[0] != 429:
                    break
                sleep(interval)
            if not confirmed or confirmed[0] == 429:
                line("expired" + after)
                return None
            status, polled = confirmed
            state = polled.get("status")
        if state == "ready" and isinstance(polled.get("key"), str):
            key, gateway_url = polled["key"], str(polled.get("gateway_url") or "")
            line("ready")
            while _yes(ask(words.get("save_question") or "Save it on this computer for AgentX? [Y/n] ")):
                try:
                    save_credentials(key, gateway_url, home)
                except OSError as exc:
                    say(could_not_save_line(exc))
                    continue
                line("saved" + after)
                return key, gateway_url
            line("not_saved" + after)
            return key, gateway_url
        if state == "expired":
            line("expired" + after)
            return None
        if state == "refused":
            say("agentx %s: %s" % ("run" if from_run else "key",
                                   polled.get("error") or "the key could not be made"))
            return None
        say(unreachable("HTTP %s" % status))
        return None
    line("expired" + after)
    return None


def _project_env_has_key():
    """Whether the project's .env sets a non-blank AGENTX_API_KEY (Node's `projectDotenvHasKey`)."""
    return bool(_project_env_value("AGENTX_API_KEY"))


def _project_env_value(wanted):
    """What the project's .env (./.env, else ../.env) sets `wanted` to, or None when it is not there or blank. The one
    reader every command uses: with two, `agentx run` saw a key that `agentx holds` did not. The last line wins."""
    from .envfile import load_env_file
    return load_env_file().get(wanted) or None


def key_for_run(env, interactive, home=None, **step):
    """The variables `agentx run`'s command gets when the environment has no key: the saved key (said,
    with what it changes), else the key step's, when a person is there to say yes. A key in the
    environment or in the project's .env always wins, so one key per customer and a team's key are
    never overridden; which one it is, is said."""
    say = step.get("say") or _say
    set_already = resolve_api_key(environ=env)
    if set_already:
        say(key_in_shell_line(set_already, home))
        return {}
    # A key in the project's .env (./.env, else ../.env, as the CLI reads it) is the app's own: no
    # question, and no saved key injected over it (load_dotenv never overrides a set variable).
    if _project_env_has_key():
        # Set, and blank: a real one returned above.
        say(blank_key_line(env, home) if "AGENTX_API_KEY" in env
            else key_in_dotenv_line(_project_env_value("AGENTX_API_KEY"), home))
        return {}

    def add(key, gateway_url):
        out = {"AGENTX_API_KEY": key}
        # Always an address with the key, also when none was saved with it: left out, the agent took the one in the
        # project's .env, which anyone can write, and sent it the key.
        if not (env.get("AGENTX_GATEWAY_URL") or "").strip():
            out["AGENTX_GATEWAY_URL"] = gateway_url or DEFAULT_GATEWAY_URL
        return out

    saved = read_credentials(home)
    if saved:
        say(using_saved_key_line(env, saved[0], _instead_of_env(saved[1], _project_env_value("AGENTX_GATEWAY_URL"), env)))
        return add(*saved)
    if not offers_key_step(env, interactive, home):
        return {}
    got = key_step(env, home=home, from_run=True, **step)
    return add(*got) if got else {}


def main(argv):
    """`agentx key`: the key step on purpose, with no question first."""
    if argv[:1] and argv[0] in ("-h", "--help", "help"):
        print("agentx key\n\nGets a free AgentX key in about a minute: it prints a link, you sign up "
              "in the browser, and the key comes back to this terminal. It is never shown. If you say "
              "yes, it is saved in ~/.agentx/credentials (only you can read it). agentx run, and the "
              "commands that ask your gateway, use the saved key when neither your shell nor your "
              "project's .env sets one.")
        return 0
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        _say("agentx key: this needs a terminal you can answer in. Run it in one, or set "
             "AGENTX_API_KEY.")
        return 2
    return key_command(dict(os.environ))


# Said by the key command when the shell, else the project's .env, already sets a key (Node's run.ts, word
# for word).
SHELL_KEY_WINS = ("Your shell already sets AGENTX_API_KEY, so agentx run uses that key here, "
                  "not one from this command.")
ENV_KEY_WINS = ("Your project's .env already sets AGENTX_API_KEY, so agentx run uses that key here, "
                "not one from this command.")
ENV_KEY_ANYWAY = "Get another key for this computer anyway? An email can get three keys a day. [y/N] "


def key_command(env, home=None, ask=terminal_ask, say=_say, **step):
    """The key command once it has a terminal: a key the shell or the project's .env sets wins in
    `agentx run`, the shell's first, so one got here would go unused there and spend this email's key
    for the day: said, and asked, first."""
    if read_credentials(home):
        say("You already have a key saved in ~/.agentx/credentials. A new one replaces it if you "
            "save it.")
    wins = (SHELL_KEY_WINS if resolve_api_key(environ=env)
            else ENV_KEY_WINS if _project_env_has_key() else None)
    if wins:
        say(wins)
        if (ask(ENV_KEY_ANYWAY) or "").strip().lower() not in ("y", "yes"):
            return 0
    return 0 if key_step(env, home=home, from_run=False, ask=ask, say=say, **step) else 1
