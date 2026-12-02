"""Which environment a call lands in, worked out from what the call points at.

`AGENTX_ENVIRONMENT` is what a process SAYS it is. A laptop holding production credentials says
dev. This module looks at the call's target instead, using facts readable on this machine with no
network call, and labels the call with the environment a person mapped that target to, with the
reason in words.

THE SIGNALS (each one only where the call shows it):

* key mode: a live or test key (`credentials.KEY_KINDS`, Stripe today). For an SDK tool, the keys
  its code is linked to; for a shell command, a key variable the command names or a key written
  in it; for an MCP server, the keys the server was started with.
* Kubernetes context: `kubectl`/`helm` with `--context` (`--kube-context` for helm), else a
  context an earlier step on the line switched to (`kubectl config use-context`, `kubectx`), else
  the `current-context` of the first kubeconfig file (`--kubeconfig`, `KUBECONFIG`, else
  `~/.kube/config`).
* Terraform workspace: `terraform`/`tofu`, from `TF_WORKSPACE`, else a workspace an earlier step
  selected in the same folder (`terraform workspace select`/`new`), else `.terraform/environment`
  in the folder it runs in (`-chdir=`, or a `cd` before it), else `default` when `.terraform`
  exists.
* AWS profile and account: `aws` with `--profile`, else `AWS_PROFILE`; the account from that
  profile's `role_arn` or `sso_account_id` in the AWS config file. No `sts` call.

A variable the line sets is read the ways a shell sets it: `NAME=value` in front of the step
(also after `sudo`, `env`, `nohup`), `export`/cmd's `set` before it, a PowerShell `$env:NAME =`.
A home folder at the start of a path (`~`, `$HOME`, `%USERPROFILE%`) is written out, as the shell
does. Not opened: a command inside another one's argument (`bash -c "..."`, `python -c "..."`).

THE MAP (`.agentx/environments.json`, written by `agentx env set`, committed so a team shares it):

    {"version": 1, "environments": {
        "prod": {"kube_contexts": ["prod-us-east"], "aws_accounts": ["123456789012"],
                 "tf_workspaces": ["production"], "key_modes": ["live"]},
        "dev":  {"kube_contexts": ["kind-local"], "tf_workspaces": ["default", "dev"],
                 "key_modes": ["test"]}}}

THE DECISION (`decide`), in a fixed order, always with a reason:

1. No map file: the signals are not used. The declared `AGENTX_ENVIRONMENT`, else none, exactly
   as before this module existed. Nothing changes until a person writes a map.
2. A map that cannot be read: unknown, so the strictest applies (and the reason says why).
3. A signal of a kind the map lists, whose value the map names: the call is in that environment.
   Two signals naming different environments: the call is in BOTH, so a rule for either applies
   and a number rule uses the lower number. No ranking of environments is needed.
4. A signal of a kind the map lists, whose value it does not name: unknown, the strictest.
   A kind the map never lists is not read (a team that maps only kube contexts has not said
   anything about keys). For AWS, accounts and profiles speak together: a profile the map does
   not list is read by its account.
5. A tool AgentX reads (kubectl, helm, terraform, tofu, aws) whose target cannot be read (no
   context, no workspace, a profile whose account only sts can name), when the map lists that
   kind: unknown, the strictest, never the declared name. The machine saying dev does not make
   a call it cannot place a dev call.
6. No signal: the declared `AGENTX_ENVIRONMENT`, else none (the strictest).

When the target says one thing and `AGENTX_ENVIRONMENT` another, `mismatch` carries the sentence.

A label with a reason, never a security boundary: a script, a Makefile target or a CI job can hide
its target. No secret value is read into a label or a reason: a key is named by its variable.

Pure standard library, import-safe at SDK load, never raises from the readers callers use.
"""
import json
import os
import re
import shlex

from .team_rules import ENV_RE

MAP_FILE = os.path.join(".agentx", "environments.json")
_FILE_VERSION = 1
# The kinds of identifier a map holds, in the order a person reads them.
KINDS = ("kube_contexts", "tf_workspaces", "aws_accounts", "aws_profiles", "key_modes")
KEY_MODES = ("live", "test")
# What an unknown or unnamed environment means for a rule, in the words a person reads: a rule
# kept to one environment still applies, and a number rule uses its lowest limit.
EVERYWHERE = "so it is checked as if it were in every environment"
# Kube context names may carry `:` and `/` (EKS: arn:aws:eks:us-east-1:123:cluster/prod).
_VALUE_RE = re.compile(r"^[A-Za-z0-9_.:@/+=-]{1,253}\Z")
_ACCOUNT_RE = re.compile(r"^\d{12}\Z")
_READ_CAP = 1024 * 1024          # a config file larger than this is not read

# What each kind is called in a sentence.
_KIND_WORDS = {
    "kube_contexts": "kube context",
    "tf_workspaces": "Terraform workspace",
    "aws_accounts": "AWS account",
    "aws_profiles": "AWS profile",
    "key_modes": "key",
}

# The flag `agentx env set` takes for each kind.
FLAGS = {
    "--kube-context": "kube_contexts",
    "--tf-workspace": "tf_workspaces",
    "--aws-account": "aws_accounts",
    "--aws-profile": "aws_profiles",
    "--key-mode": "key_modes",
}


# ---- the map ------------------------------------------------------------------------------------

def map_path(path=None, project=None):
    """Explicit arg, else `AGENTX_ENVIRONMENTS_FILE`, else `<project>/.agentx/environments.json`
    (the project the hook names, or the one this process is in), as team rules are found."""
    if path:
        return path
    if os.environ.get("AGENTX_ENVIRONMENTS_FILE"):
        return os.environ["AGENTX_ENVIRONMENTS_FILE"]
    from .overrides import _anchored_root
    return os.path.join(project or _anchored_root(), MAP_FILE)


def check_value(kind, value):
    """`value` as stored for `kind`, or raises ValueError saying what is wrong."""
    if kind not in KINDS:
        raise ValueError("%r is not a kind of identifier AgentX reads" % (kind,))
    if not isinstance(value, str) or not value.strip():
        raise ValueError("a %s needs a name" % _KIND_WORDS[kind])
    value = value.strip()
    if kind == "key_modes":
        if value.lower() not in KEY_MODES:
            raise ValueError("a key mode is live or test, not %r" % value[:40])
        return value.lower()
    if kind == "aws_accounts":
        if not _ACCOUNT_RE.match(value):
            raise ValueError("an AWS account is 12 digits, not %r" % value[:40])
        return value
    if not _VALUE_RE.match(value):
        raise ValueError("%r is not a %s name AgentX can store" % (value[:40], _KIND_WORDS[kind]))
    return value


def _check_map(data, p):
    if not isinstance(data, dict) or not isinstance(data.get("environments"), dict):
        raise ValueError("%s has no \"environments\"" % p)
    if data.get("version", _FILE_VERSION) != _FILE_VERSION:
        raise ValueError("%s is version %r; this AgentX reads version %d"
                         % (p, data.get("version"), _FILE_VERSION))
    out = {}
    for env, ids in data["environments"].items():
        if not isinstance(env, str) or not ENV_RE.match(env):
            raise ValueError("%s names an environment %r: use a short lower-case name such as "
                             "prod or dev" % (p, str(env)[:40]))
        if not isinstance(ids, dict):
            raise ValueError("%s: %s is not a list of identifiers" % (p, env))
        out[env] = {}
        for kind, values in ids.items():
            if kind not in KINDS:
                raise ValueError("%s: %s has %r, which AgentX does not read (it reads %s)"
                                 % (p, env, str(kind)[:40], ", ".join(KINDS)))
            if not isinstance(values, list):
                raise ValueError("%s: %s's %s is not a list" % (p, env, kind))
            try:
                out[env][kind] = [check_value(kind, v) for v in values]
            except ValueError as err:
                raise ValueError("%s: %s: %s" % (p, env, err))
    return out


def read_map(path=None, project=None):
    """The map as {environment: {kind: [values]}}, None when there is no file. Raises
    ValueError naming the file when it cannot be read."""
    p = map_path(path, project)
    if not os.path.exists(p):
        return None
    try:
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError) as err:
        raise ValueError("%s could not be read: %s" % (p, err))
    return _check_map(data, p)


_STATE_CACHE = {}


def map_state(path=None, project=None):
    """("read", map), ("no file", None) or ("damaged", the reason). Never raises. Read again
    only when the file's size or modified time changes: an SDK agent asks on every call."""
    try:
        p = map_path(path, project)
        try:
            st = os.stat(p)
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            return "no file", None
        hit = _STATE_CACHE.get(p)
        if not (hit and hit[0] == stamp):
            try:
                m = read_map(p)
                read = ("no file", None) if m is None else ("read", m)
            except Exception as err:
                read = ("damaged", str(err))
            _STATE_CACHE.clear()          # one map in use per process
            hit = _STATE_CACHE[p] = (stamp, read)
        state, m = hit[1]
        # A copy: `agentx env set` edits the map it is given before writing it.
        return state, ({e: {k: list(v) for k, v in ids.items()} for e, ids in m.items()}
                       if state == "read" else m)
    except Exception as err:
        return "damaged", str(err)


def where_listed(env_map, kind, value):
    """The environments `env_map` lists `value` under, for `kind`, sorted."""
    if kind == "key_modes":
        value = str(value).lower()
    return sorted(e for e, ids in (env_map or {}).items() if value in ids.get(kind, ()))


def kinds_mapped(env_map):
    return {k for ids in (env_map or {}).values() for k, v in ids.items() if v}


def write_map(env_map, path=None, project=None):
    """Write `env_map` ({environment: {kind: [values]}}) as the map file. Kinds with no values
    and environments with no identifiers are dropped."""
    p = map_path(path, project)
    clean = {}
    for env in sorted(env_map):
        ids = {k: list(dict.fromkeys(env_map[env].get(k, []))) for k in KINDS
               if env_map[env].get(k)}
        if ids:
            clean[env] = ids
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"version": _FILE_VERSION, "environments": clean}, f, indent=2)
        f.write("\n")
    os.replace(tmp, p)
    return p


# ---- reading what the call points at ------------------------------------------------------------

def _signal(kind, value, where):
    return {"kind": kind, "value": value, "where": where}


def _unreadable(kind, sentence):
    """A tool AgentX reads ran, but its target of `kind` cannot be read: unknown when the map
    lists that kind (`decide`), rather than the machine's declared name."""
    return {"kind": kind, "value": None, "where": sentence, "unreadable": sentence}


def _tool_name(word):
    base = re.split(r"[\\/]", word)[-1]
    return base[:-4] if base.lower().endswith(".exe") else base


def describe_signal(s):
    """A signal in words: "kube context prod-us-east", "a live key (STRIPE_SECRET_KEY)"."""
    if s["kind"] == "key_modes":
        return "a %s key (%s)" % (s["value"], s["where"])
    return "%s %s" % (_KIND_WORDS[s["kind"]], s["value"])


def _read_text(p):
    try:
        if os.path.getsize(p) > _READ_CAP:
            return None
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def _home(environ):
    return environ.get("HOME") or environ.get("USERPROFILE") or os.path.expanduser("~")


def kubeconfig_files(environ):
    raw = environ.get("KUBECONFIG")
    if raw:
        return [p for p in raw.split(os.pathsep) if p]
    return [os.path.join(_home(environ), ".kube", "config")]


_CURRENT_CONTEXT_RE = re.compile(r"^current-context:[ \t]*(.*?)[ \t]*$", re.M)


def current_kube_context(environ):
    """(the current context, the file it came from), or (None, None). As kubectl does, the first
    file in `KUBECONFIG` that sets one wins."""
    for p in kubeconfig_files(environ):
        text = _read_text(p)
        if not text:
            continue
        m = _CURRENT_CONTEXT_RE.search(text)
        if m:
            name = m.group(1).strip().strip("'\"")
            if name and _VALUE_RE.match(name):
                return name, p
    return None, None


def kube_contexts(environ):
    """Every context name in the kubeconfig files, in file order (for `agentx env draft`)."""
    names = []
    for p in kubeconfig_files(environ):
        text = _read_text(p) or ""
        section = None
        for line in text.splitlines():
            if line and not line[0].isspace() and not line.startswith("-"):
                section = line.split(":", 1)[0].strip()
                continue
            if section != "contexts":
                continue
            # `- name: x` or `  name: x` at the item's own level; the context's cluster and user
            # are nested one level deeper and are not names.
            m = re.match(r"^(?:- |  )name:[ \t]*(.+?)[ \t]*$", line)
            if m:
                name = m.group(1).strip("'\"")
                if _VALUE_RE.match(name) and name not in names:
                    names.append(name)
    return names


def terraform_workspace(folder, environ):
    """(workspace, where) for a Terraform run in `folder`, or (None, None)."""
    ws = environ.get("TF_WORKSPACE")
    if ws and _VALUE_RE.match(ws):
        return ws, "TF_WORKSPACE"
    # TF_DATA_DIR moves the .terraform folder (relative to the folder Terraform runs in).
    data = environ.get("TF_DATA_DIR") or ".terraform"
    tf = os.path.join(folder or ".", data)
    shown = "TF_DATA_DIR" if environ.get("TF_DATA_DIR") else ".terraform"
    text = _read_text(os.path.join(tf, "environment"))
    if text and text.strip() and _VALUE_RE.match(text.strip()):
        return text.strip(), "%s/environment" % shown
    if os.path.isdir(tf):
        return "default", "no workspace selected in %s" % shown
    return None, None


def terraform_workspaces(folder):
    """Workspaces a local state folder shows (for `agentx env draft`)."""
    names = []
    d = os.path.join(folder or ".", "terraform.tfstate.d")
    try:
        names = sorted(n for n in os.listdir(d) if os.path.isdir(os.path.join(d, n))
                       and _VALUE_RE.match(n))
    except OSError:
        pass
    return names


_ARN_ACCOUNT_RE = re.compile(r"^arn:aws[a-z-]*:iam::(\d{12}):")


def aws_profiles(environ):
    """{profile: account or None} from the AWS config file (`AWS_CONFIG_FILE`, else
    `~/.aws/config`). The account comes from `role_arn` or `sso_account_id`; a profile with only
    access keys has none (no `sts` call is made to find it)."""
    import configparser
    p = environ.get("AWS_CONFIG_FILE") or os.path.join(_home(environ), ".aws", "config")
    text = _read_text(p)
    if not text:
        return {}
    cp = configparser.RawConfigParser(strict=False)
    try:
        cp.read_string(text)
    except configparser.Error:
        return {}
    out = {}
    for section in cp.sections():
        name = section[len("profile "):].strip() if section.startswith("profile ") else section
        if section != "default" and not section.startswith("profile "):
            continue            # sso-session and services sections are not profiles
        if not _VALUE_RE.match(name):
            continue
        account = None
        sso = cp.get(section, "sso_account_id", fallback="").strip()
        arn = _ARN_ACCOUNT_RE.match(cp.get(section, "role_arn", fallback="").strip())
        if arn:
            account = arn.group(1)
        elif _ACCOUNT_RE.match(sso):
            account = sso
        out[name] = account
    return out


def _key_mode_of(value):
    """"live", "test" or None for a value of a key shape whose provider issues both."""
    from .credentials import describe
    try:
        d = describe("x", value)
    except Exception:
        return None
    if not d or d.get("live") is None:
        return None
    return "live" if d["live"] else "test"


def key_signals(held_list, sources=None):
    """Key-mode signals from held keys (credentials.held_in), limited to the variables in
    `sources` when given (the keys a tool is linked to, or a command names)."""
    out = []
    for d in held_list or ():
        if d.get("live") is None:
            continue
        if sources is not None and d.get("source") not in sources:
            continue
        out.append(_signal("key_modes", "live" if d["live"] else "test", str(d["source"])))
    return out


# ---- a shell command -----------------------------------------------------------------------------

_TOOLS = {"kubectl": "kube", "helm": "kube", "terraform": "tf", "tofu": "tf", "aws": "aws"}
# Words in front of a tool that run it unchanged: passed over, with any NAME=value among them
# and their own options (`timeout 60`, `nice -n 10`, `xargs -0`).
_WRAPPERS = ("sudo", "doas", "env", "exec", "time", "nohup", "timeout", "nice", "ionice",
             "stdbuf", "command", "watch", "xargs")
_WRAPPER_ARG_RE = re.compile(r"^(?:-.*|\d+(?:\.\d+)?[smhd]?)\Z")
# The kind each tool's target is, for a step that names the tool where its target cannot be read.
_KIND_OF_TOOL = {"kube": "kube_contexts", "tf": "tf_workspaces", "aws": "aws_accounts"}
# A word inside another word (`bash -c "kubectl ..."`, `['kubectl', ...]`): split on these.
_INNER_SPLIT_RE = re.compile(r"[\s'\"(),\[\]{};&|`]+")
# Not `=` or `:` in general (`npm run deploy:aws`, `--features=aws` name no tool run), only the
# value of a flag that names a program to run: `--entrypoint=kubectl`.
_RUNS_FLAG_RE = re.compile(r"^--?(?:entrypoint|command|cmd|exec|shell|program)=(.+)\Z", re.I)
# What overrides the context's own cluster, per tool: helm's is --kube-apiserver, and its -s
# means --show-only.
_KUBE_OVERRIDES = {"kubectl": ("--server", "-s", "--cluster"), "helm": ("--kube-apiserver",)}
# Words that set a variable for the steps after them: bash's export, cmd's set.
_SETTERS = ("export", "set")
# The home folder as a shell writes it at the start of a path: ~, $HOME, ${HOME}, %USERPROFILE%,
# $env:USERPROFILE. A shell expands these in a NAME=value or a flag before the tool sees them.
_HOME_RE = re.compile(r"^(?:~(?=$|[\\/])|\$HOME\b|\$\{HOME\}|%USERPROFILE%|%HOME%"
                      r"|\$env:USERPROFILE\b|\$env:HOME\b)")
_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$env:([A-Za-z_][A-Za-z0-9_]*)"
                     r"|\$([A-Za-z_][A-Za-z0-9_]*)|%([A-Za-z_][A-Za-z0-9_]*)%")
_ASSIGN_RE = re.compile(r"^(?:\$env:)?([A-Za-z_][A-Za-z0-9_]*)=(.*)\Z")
_PS_ASSIGN_RE = re.compile(r"\$env:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"]?([^'\";\s]+)")
# Settings a command can set for itself: in front of the tool, by export or set, or as a
# PowerShell assignment.
_READ_FROM_COMMAND = ("AWS_PROFILE", "AWS_CONFIG_FILE", "TF_WORKSPACE", "KUBECONFIG",
                      "AWS_ACCESS_KEY_ID", "TF_DATA_DIR")
# A run of key characters long enough to be a key whose provider issues live and test ones.
_KEYISH_RE = re.compile(r"[A-Za-z0-9_]{20,}")


def _words(command):
    # A Windows path's backslashes would be read as escapes and dropped (`C:\tools\kubectl.exe`
    # became `C:toolskubectl.exe`, which names no tool): a backslash before a name character is a
    # path separator here.
    command = re.sub(r"\\(?=[A-Za-z0-9_.\-])", "/", command)
    # A line break outside quotes ends a step, as `;` does: a multi-line command (as a coding
    # agent often sends one) was one step, so `cd infra` on the first line hid the `terraform
    # destroy` on the second. A backslash at a line's end joins the lines.
    # PowerShell's backtick and cmd's caret continue a line too, so `--context prod` on the next
    # line stays in the same step.
    command = re.sub(r"[\\`^][ \t]*\n", " ", command.replace("\r\n", "\n"))
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=";&|\n")
        lex.whitespace = " \t\r"
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return command.replace("\n", " ; ").split()


def _is_separator(word):
    """A step boundary: ;, &&, ||, |, & or a line break, alone or run together (`;\\n`)."""
    return bool(word) and set(word) <= set(";&|\n")


def _tool_of(word):
    base = re.split(r"[\\/]", word)[-1].lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return _TOOLS.get(base)


def _tools_inside(words):
    """{tool (`_TOOLS` value): the name as written} for each tool named anywhere in `words`,
    also inside a longer word, first one first."""
    found = {}
    for w in words:
        runs = _RUNS_FLAG_RE.match(w)
        for part in _INNER_SPLIT_RE.split(runs.group(1) if runs else w):
            tool = _tool_of(part) if part else None
            if tool and tool not in found:
                found[tool] = _tool_name(part)
    return found


def _expand(value, environ):
    """`value` with the home folder written out at the start of each path in it (a KUBECONFIG
    can list several), as the shell does before the tool reads it."""
    home = _home(environ)
    return os.pathsep.join(_HOME_RE.sub(lambda m: home, part, count=1)
                           for part in value.split(os.pathsep))


def _after(words, first, nexts):
    """The first word that is not a flag after `first` followed by one of `nexts`
    (`config use-context X`, `workspace select X`), else None."""
    for i in range(len(words) - 1):
        if words[i] == first and words[i + 1] in nexts:
            for w in words[i + 2:]:
                if not w.startswith("-"):
                    return w
            return None
    return None


def _flag(words, names):
    """The value of the first of `names` in `words` (`--x v` or `--x=v`), else None."""
    for i, w in enumerate(words):
        for n in names:
            if w == n and i + 1 < len(words):
                return words[i + 1]
            if w.startswith(n + "="):
                return w[len(n) + 1:]
    return None


def command_signals(command, cwd=None, environ=None):
    """The signals in one shell command (as a coding agent runs it), each naming where it was
    read. Never raises."""
    try:
        return _command_signals(str(command or ""), cwd or os.getcwd(),
                                dict(os.environ if environ is None else environ))
    except Exception:
        return []


def _command_signals(command, cwd, environ):
    from .credentials import held_in
    env = dict(environ)
    for name, value in _PS_ASSIGN_RE.findall(command):
        if name in _READ_FROM_COMMAND:
            env[name] = _expand(value, env)
    words = _words(command)
    out, seen = [], set()

    def add(s):
        key = (s["kind"], s["value"])
        if key not in seen:
            seen.add(key)
            out.append(s)

    # Split into simple commands. `NAME=value` in front of one applies to it; `cd`, `export` and
    # `set`, a context switch and a workspace selection carry into the steps after it.
    folder = cwd
    switched = None         # (the KUBECONFIG it was made in, the context) from an earlier step
    selected = {}           # folder -> the Terraform workspace an earlier step selected there
    segment, segments = [], []
    for w in words:
        if _is_separator(w):
            if segment:
                segments.append(segment)
            segment = []
        else:
            segment.append(w)
    if segment:
        segments.append(segment)
    for seg in segments:
        local = dict(env)
        # Wrappers and assignments in front, in any order: `sudo env AWS_PROFILE=x aws ...`. A
        # wrapper's own options and numbers go with it (`timeout 60`, `nice -n 10`).
        while seg:
            m = _ASSIGN_RE.match(seg[0])
            if m:
                if m.group(1) in _READ_FROM_COMMAND:
                    local[m.group(1)] = _expand(m.group(2), local)
            elif seg[0] in _WRAPPERS and len(seg) > 1:
                seg = seg[1:]
                while len(seg) > 1 and _WRAPPER_ARG_RE.match(seg[0]) and not _tool_of(seg[0]):
                    seg = seg[1:]
                continue
            else:
                break
            seg = seg[1:]
        if not seg:
            continue
        if seg[0] in _SETTERS:
            for w in seg[1:]:
                m = _ASSIGN_RE.match(w)
                if m and m.group(1) in _READ_FROM_COMMAND:
                    env[m.group(1)] = _expand(m.group(2), env)
            continue
        if seg[0] in ("cd", "pushd", "Set-Location") and len(seg) > 1:
            folder = os.path.join(folder, os.path.expanduser(seg[1]))
            continue
        if re.split(r"[\\/]", seg[0])[-1].lower() in ("kubectx", "kubectx.exe"):
            # `kubectx NAME` switches. `kubectx a=b` renames, and `kubectx` alone lists: neither
            # moves later steps. `kubectx -` (the previous one) or a name AgentX cannot read
            # ($CTX) does move them, somewhere unknown (None).
            # Its options are not names: -c/--current shows, -d deletes, -h helps (no switch);
            # -u/--unset clears the current context, so later steps land somewhere unknown.
            if len(seg) > 1 and seg[1] in ("-u", "--unset"):
                switched = (local.get("KUBECONFIG"), None)
            elif len(seg) > 1 and seg[1] != "-" and seg[1].startswith("-"):
                pass
            elif len(seg) > 1 and "=" not in seg[1]:
                switched = (local.get("KUBECONFIG"),
                            seg[1] if seg[1] != "-" and _VALUE_RE.match(seg[1]) else None)
            continue
        tool = _tool_of(seg[0])
        if tool is None:
            # A tool named inside another command (`bash -c "kubectl ..."`, `ssh host kubectl`,
            # a wrapper this reader does not know, a commit message) is not read: its target is
            # unknown, never the machine's declared name (decision rule 5).
            for inner, name in _tools_inside(seg).items():
                add(_unreadable(_KIND_OF_TOOL[inner], "%s is named inside another command, "
                                "where AgentX cannot read what it targets" % name))
            continue
        if tool == "kube":
            kubeconfig = _flag(seg, ("--kubeconfig",))
            if kubeconfig:
                local["KUBECONFIG"] = _expand(kubeconfig, local)
            new = _after(seg, "config", ("use-context", "use"))
            if new:
                # Edits the kubeconfig and acts on no cluster: it says where later steps land,
                # unknown (None) when the name cannot be read ($CTX).
                switched = (local.get("KUBECONFIG"), new if _VALUE_RE.match(new) else None)
                continue
            flag = "--kube-context" if _flag(seg, ("--kube-context",)) else "--context"
            ctx = _flag(seg, (flag,))
            flags = _KUBE_OVERRIDES.get(_tool_name(seg[0]).lower(), ())
            # The tool's own words only: after `--` they belong to the command run in the pod
            # (`kubectl exec web -- ls -sh`).
            own = seg[:seg.index("--")] if "--" in seg else seg
            override = next((f for f in flags if _flag(own, (f,))), None)
            if override is None and "-s" in flags and any(
                    w.startswith("-s") and len(w) > 2 and not w.startswith("--") for w in own[1:]):
                override = "-s"         # attached: -shttps://prod.example
            if override:
                # The cluster is not the context's own: what it is, only the flag's value says.
                add(_unreadable("kube_contexts", "%s's %s flag overrides the context"
                                % (_tool_name(seg[0]), override)))
            elif ctx is not None and not _VALUE_RE.match(ctx):
                add(_unreadable("kube_contexts", "the %s flag names %s, which AgentX cannot read"
                                % (flag, ctx[:40])))
            elif ctx:
                add(_signal("kube_contexts", ctx, "the %s flag" % flag))
            elif switched and switched[0] == local.get("KUBECONFIG"):
                if switched[1] is None:
                    add(_unreadable("kube_contexts", "an earlier step switches to a context "
                                    "AgentX cannot read"))
                else:
                    add(_signal("kube_contexts", switched[1], "a switch earlier in the command"))
            else:
                ctx, src = current_kube_context(local)
                if ctx:
                    add(_signal("kube_contexts", ctx, "current-context in %s" % src))
                else:
                    add(_unreadable("kube_contexts", "%s names no context AgentX can read"
                                    % _tool_name(seg[0])))
        elif tool == "tf":
            chdir = _flag(seg, ("-chdir", "--chdir"))
            where = os.path.normpath(os.path.join(folder, chdir) if chdir else folder)
            new = _after(seg, "workspace", ("select", "new"))
            if new:
                # Changes which workspace later runs in this folder use; touches no resource.
                # Unknown (None) when the name cannot be read ($WS).
                selected[where] = new if _VALUE_RE.match(new) else None
                continue
            if local.get("TF_WORKSPACE") and not _VALUE_RE.match(local["TF_WORKSPACE"]):
                # TF_WORKSPACE=$WS: it beats the folder's workspace, and AgentX cannot read it,
                # so the folder's own must not be read in its place.
                add(_unreadable("tf_workspaces", "TF_WORKSPACE is %s, which AgentX cannot read"
                                % local["TF_WORKSPACE"][:40]))
                continue
            ws, src = terraform_workspace(where, local)
            if where in selected and src != "TF_WORKSPACE":
                ws, src = selected[where], "a workspace selected earlier in the command"
                if ws is None:
                    add(_unreadable("tf_workspaces", "an earlier step selects a workspace AgentX "
                                    "cannot read"))
                    continue
            if ws:
                add(_signal("tf_workspaces", ws, src))
            else:
                add(_unreadable("tf_workspaces", "%s runs in a folder that shows no workspace "
                                "AgentX can read" % _tool_name(seg[0])))
        elif tool == "aws":
            profile = _flag(seg, ("--profile",))
            src = "the --profile flag"
            if not profile and local.get("AWS_ACCESS_KEY_ID"):
                # Keys in the environment beat AWS_PROFILE and the default profile (only a
                # --profile flag beats them), and only sts names their account.
                add(_unreadable("aws_accounts", "aws runs with AWS_ACCESS_KEY_ID set, whose "
                                "account AgentX cannot read"))
                continue
            if not profile:
                profile = local.get("AWS_PROFILE") or local.get("AWS_DEFAULT_PROFILE")
                src = "AWS_PROFILE"
            profiles = aws_profiles(local)
            if not profile and "default" in profiles:
                profile, src = "default", "the default profile"
            if profile and _VALUE_RE.match(profile):
                s = _signal("aws_profiles", profile, src)
                if not profiles.get(profile):
                    # Only an sts call names its account. Unknown, unless the map lists the
                    # profile itself (`decide`).
                    s["no_account"] = True
                add(s)
                if profiles.get(profile):
                    add(_signal("aws_accounts", profiles[profile],
                                "profile %s in the AWS config file" % profile))
            else:
                add(_unreadable("aws_accounts", "aws names no profile AgentX can read"))
    # Keys: a variable the command names, or a key written into it.
    named = {next(g for g in m if g) for m in _VAR_RE.findall(command)}
    for s in key_signals(held_in({k: v for k, v in env.items() if k in named}), named):
        add(s)
    for run in _KEYISH_RE.findall(command):
        mode = _key_mode_of(run)
        if mode:
            add(_signal("key_modes", mode, "a key written in the command"))
    return out


# ---- the decision ---------------------------------------------------------------------------------

def declared_environment(environ=None):
    """`AGENTX_ENVIRONMENT` when it is a short lower-case name, else None."""
    raw = (os.environ if environ is None else environ).get("AGENTX_ENVIRONMENT", "")
    return raw if raw and ENV_RE.match(raw) else None


def decide(signals, state, env_map_or_reason, declared=None):
    """The label for one call: {"environments": [...], "source": ..., "why": ..., "mismatch": ...}.

    `state` and `env_map_or_reason` are what `map_state` returned. `environments` is empty when
    the call's environment is unknown or unnamed: every reader then uses the strictest, as
    `--hold-at` always has. `source` is "target", "declared", "unknown" or "none"."""
    signals = list(signals or ())
    if state == "damaged":
        return {"environments": [], "source": "unknown", "mismatch": None,
                "why": "the environment map could not be read (%s), %s"
                       % (env_map_or_reason, EVERYWHERE)}
    env_map = env_map_or_reason if state == "read" else None
    if env_map is not None:
        mapped = kinds_mapped(env_map)
        # The map speaks for AWS when it lists accounts or profiles: either names where a call lands.
        aws_mapped = bool(mapped & {"aws_accounts", "aws_profiles"})
        found, reasons, uses, unknown, unread, todo = set(), [], [], [], [], []
        for s in signals:
            kind = s["kind"]
            speaks = aws_mapped if kind.startswith("aws_") else kind in mapped
            if s.get("unreadable"):
                if speaks:
                    unread.append(s["unreadable"])
                continue
            envs = where_listed(env_map, kind, s["value"]) if kind in mapped else []
            if envs:
                found.update(envs)
                reasons.append("%s is in your %s list" % (describe_signal(s), " and ".join(envs)))
                uses.append("%s, which your map lists as %s" % (describe_signal(s),
                                                                " and ".join(envs)))
            elif kind == "aws_profiles":
                # A profile the map does not list is read by its account, beside it. One with
                # no account AgentX can read is unknown, and the person can list it.
                if s.get("no_account") and speaks:
                    unread.append("AWS profile %s has no account AgentX can read" % s["value"])
                    # The command mid-sentence: a caller ends the reason with a full stop, and
                    # a copied `default.` would be saved as a profile name.
                    todo.append("Run agentx env set ENV --aws-profile %s to label it"
                                % s["value"])
                elif "aws_profiles" in mapped and "aws_accounts" not in mapped:
                    unknown.append(s)      # no account list to fall back to
            elif kind in mapped:
                unknown.append(s)
        if unknown or unread:
            parts = []
            if unknown:
                parts.append("%s %s not in the environment map"
                             % ("; ".join(describe_signal(s) for s in unknown),
                                "is" if len(unknown) == 1 else "are"))
            parts.extend(dict.fromkeys(unread))
            why = "%s, %s" % ("; ".join(parts), EVERYWHERE)
            if todo:
                why += ". " + ". ".join(dict.fromkeys(todo))
            return {"environments": [], "source": "unknown", "mismatch": None, "why": why}
        if found:
            envs = sorted(found)
            mismatch = None
            if declared and declared not in envs:
                mismatch = ("AGENTX_ENVIRONMENT says %s; this call uses %s"
                            % (declared, "; and ".join(uses)))
            why = "; ".join(reasons)
            if len(envs) > 1:
                why += ", so the rules for %s all apply" % " and ".join(envs)
            return {"environments": envs, "source": "target", "why": why, "mismatch": mismatch}
    if declared:
        return {"environments": [declared], "source": "declared", "mismatch": None,
                "why": "AGENTX_ENVIRONMENT says %s" % declared}
    return {"environments": [], "source": "none", "mismatch": None,
            "why": "no environment is named, %s" % EVERYWHERE}


def label(decision):
    """The decision in a few words for a list: "prod", "prod and dev", "unknown", "none"."""
    if decision["environments"]:
        return " and ".join(decision["environments"])
    return "unknown" if decision["source"] == "unknown" else "none"


def for_command(command, cwd=None, environ=None, path=None, project=None):
    """The decision for a shell command. Never raises: a failure reads as unknown."""
    environ = os.environ if environ is None else environ
    try:
        state, m = map_state(path, project)
        sigs = command_signals(command, cwd, environ) if state != "no file" else []
        return decide(sigs, state, m, declared_environment(environ))
    except Exception:
        return {"environments": [], "source": "unknown", "mismatch": None,
                "why": "the environment could not be worked out, %s" % EVERYWHERE}


def for_keys(held_list, sources=None, extra=(), environ=None, path=None, project=None):
    """The decision for an SDK tool or an MCP server: the key modes of the keys it uses (all of
    `held_list` when `sources` is None), plus any `extra` signals. Never raises."""
    environ = os.environ if environ is None else environ
    try:
        state, m = map_state(path, project)
        sigs = (key_signals(held_list, sources) + list(extra)) if state != "no file" else []
        return decide(sigs, state, m, declared_environment(environ))
    except Exception:
        return {"environments": [], "source": "unknown", "mismatch": None,
                "why": "the environment could not be worked out, %s" % EVERYWHERE}


def _display(p):
    """A path as a person reads it: relative to this folder when inside it."""
    try:
        rel = os.path.relpath(p)
        return p if rel.startswith("..") else rel
    except ValueError:
        return p


def _id_words(kind, value):
    """One identifier as a map lists it: "kube context prod-us-east", "live keys"."""
    return "%s keys" % value if kind == "key_modes" else "%s %s" % (_KIND_WORDS[kind], value)


def _ids_words(ids):
    return "; ".join(_id_words(kind, v) for kind in KINDS for v in ids.get(kind, ()))


# Words in a name that suggest an environment. Only ever a suggestion the person confirms.
_HINTS = (
    ("prod", re.compile(r"(^|[^a-z])(prod|production|prd|live)([^a-z]|$)", re.I)),
    ("staging", re.compile(r"(^|[^a-z])(staging|stage|stg|preprod|uat)([^a-z]|$)", re.I)),
    ("dev", re.compile(r"(^|[^a-z])(dev|development|local|kind|minikube|docker-desktop|sandbox)"
                       r"([^a-z]|$)", re.I)),
    ("test", re.compile(r"(^|[^a-z])(test|testing|qa)([^a-z]|$)", re.I)),
)


def suggest(name):
    """The environment a name hints at ("prod" for prod-us-east), or None."""
    for env, rx in _HINTS:
        if rx.search(str(name or "")):
            return env
    return None


def seen_here(environ=None, folder=None):
    """What this machine shows, for `agentx env draft`: [(kind, value, what it is, hint)]."""
    from .credentials import held_in
    environ = dict(os.environ if environ is None else environ)
    out = []
    for ctx in kube_contexts(environ):
        out.append(("kube_contexts", ctx, "kube context %s" % ctx, suggest(ctx)))
    for ws in ([terraform_workspace(folder or os.getcwd(), environ)[0]]
               + terraform_workspaces(folder or os.getcwd())):
        if ws and not any(k == "tf_workspaces" and v == ws for k, v, _w, _h in out):
            out.append(("tf_workspaces", ws, "Terraform workspace %s" % ws, suggest(ws)))
    for profile, account in sorted(aws_profiles(environ).items()):
        if account:
            out.append(("aws_accounts", account, "AWS account %s (profile %s)" % (account, profile),
                        suggest(profile)))
        else:
            out.append(("aws_profiles", profile, "AWS profile %s" % profile, suggest(profile)))
    for s in key_signals(held_in(environ)):
        if not any(k == "key_modes" and v == s["value"] for k, v, _w, _h in out):
            out.append(("key_modes", s["value"], "a %s key (%s)" % (s["value"], s["where"]),
                        "prod" if s["value"] == "live" else "dev"))
    return out


_FLAG_OF = {kind: flag for flag, kind in FLAGS.items()}

_USAGE = """usage: agentx env                      what this folder's calls point at, by your map
       agentx env check "COMMAND"      the environment one shell command lands in, and why
       agentx env draft                the identifiers this machine shows, with suggestions
       agentx env set ENV [identifiers]
       agentx env remove ENV [identifiers]

A team rule kept to one environment (agentx rule add ... --only-in prod) is
checked only for calls that land there. AgentX works that out from what a
call targets, using the map in .agentx/environments.json: commit it, and
teammates' calls are labelled the same way. A call whose target the map does
not name, or cannot be read, is checked as if it were in every environment.
Without a map, AGENTX_ENVIRONMENT names the environment.

Identifiers (repeat any of them):
  --kube-context NAME   a Kubernetes context (kubectl --context, or current-context)
  --tf-workspace NAME   a Terraform workspace
  --aws-account ID      an AWS account, read from the profile's role or SSO account
  --aws-profile NAME    an AWS profile whose account AgentX cannot read
  --key-mode live|test  calls using a live or a test key (Stripe)
"""


def _parse_ids(args):
    """(environment, {kind: [values]}) from `ENV --flag value ...`; raises ValueError."""
    if not args or args[0].startswith("--"):
        raise ValueError("name the environment first, such as: agentx env set prod "
                         "--kube-context prod-us-east")
    env, ids, i = args[0], {}, 1
    if not ENV_RE.match(env):
        raise ValueError("%r is not an environment name: use a short lower-case name such as "
                         "prod or dev" % env[:40])
    while i < len(args):
        kind = FLAGS.get(args[i])
        if kind is None or i + 1 >= len(args):
            raise ValueError("%s is not an identifier AgentX reads (%s)"
                             % (args[i], ", ".join(FLAGS)))
        ids.setdefault(kind, []).append(check_value(kind, args[i + 1]))
        i += 2
    return env, ids


def _print_map(env_map):
    width = max(len(e) for e in env_map)
    for env in sorted(env_map):
        print("  %-*s  %s" % (width, env, _ids_words(env_map[env]) or "(nothing listed)"))


def _show(environ):
    state, m = map_state()
    p = _display(map_path())
    declared = declared_environment(environ)
    raw = environ.get("AGENTX_ENVIRONMENT", "")
    if state == "damaged":
        print("%s." % m)
        print("Until it is fixed, every rule kept to an environment is checked on every call.")
        print("Fix the file by hand, or put back the copy git has: git restore %s" % p)
        return 1
    if state == "no file":
        print("No environment map here yet (%s)." % p)
        print("Without one, a call's environment is AGENTX_ENVIRONMENT: %s."
              % (declared or ("%s, %s" % ("%r, which is not used" % raw[:40] if raw else "not set",
                                          "so a rule kept to one environment checks every call"))))
        print("To start one from what this machine shows: agentx env draft")
        return 0
    print("Your environment map (%s):" % p)
    _print_map(m)
    print("")
    shown = []
    for kind, value, what, _hint in seen_here(environ):
        envs = where_listed(m, kind, value)
        if envs:
            shown.append("  %s: %s" % (what, " and ".join(envs)))
        elif kind == "aws_profiles" and kinds_mapped(m) & {"aws_accounts", "aws_profiles"}:
            # Only a profile with no account in the config is listed by name here (`decide`).
            shown.append("  %s: no account AgentX can read, so a call using it is checked as if "
                         "it were in every environment. Run agentx env set ENV --aws-profile %s "
                         "to label it" % (what, value))
        elif kind in kinds_mapped(m):
            shown.append("  %s: not in the map, so a call to it is checked as if it were in "
                         "every environment" % what)
    if "tf_workspaces" in kinds_mapped(m) and not any(
            k == "tf_workspaces" for k, _v, _w, _h in seen_here(environ)):
        # Read from this folder only, as `draft` says: silence here read as "not read".
        shown.append("  Terraform: no workspace in this folder, so a run here is checked as if it "
                     "were in every environment (a run in a Terraform folder, or after a cd into "
                     "one, is read there)")
    if shown:
        print("What this machine shows:")
        for line in shown:
            print(line)
        print("")
    print("AGENTX_ENVIRONMENT: %s. It names a call's environment only when the call shows no "
          "target." % (declared or "not set"))
    print("To check one command: agentx env check \"kubectl delete namespace web\"")
    return 0


def _draft(environ):
    found = seen_here(environ)
    state, m = map_state()
    if state == "damaged":
        print("%s." % m)
        print("Fix the file by hand, or put back the copy git has: git restore %s"
              % _display(map_path()))
        return 1
    if not found:
        print("This machine shows no Kubernetes context, Terraform workspace, AWS profile or "
              "live or test key to map.")
        print("Write one by hand: agentx env set prod --kube-context NAME")
        return 0
    print("What this machine shows. A suggestion comes from the name only: check each one "
          "before you save it.")
    width = max(len(w) for _k, _v, w, _h in found)
    groups, unsure, mapped = {}, [], []
    for kind, value, what, hint in found:
        already = where_listed(m, kind, value) if state == "read" else []
        if already:
            mapped.append(what)
            print("  %-*s  already in your map as %s" % (width, what, " and ".join(already)))
            continue
        said = ("looks like %s" % hint) if hint else "no hint in the name"
        if kind == "aws_profiles":
            # Since a call through it is unknown until the map lists it (`decide`), say why.
            said += "; no account in your AWS config, so list the profile itself"
        print("  %-*s  %s" % (width, what, said))
        if hint:
            groups.setdefault(hint, []).append((kind, value))
        else:
            unsure.append((kind, value, what))
    if not any(k == "tf_workspaces" for k, _v, _w, _h in found):
        print("  Terraform workspaces are read from this folder only: run agentx env draft in each "
              "Terraform folder, or add one with --tf-workspace NAME.")
    if groups:
        print("")
        print("To save the suggestions, run these (change any that are wrong first):")
        for env in sorted(groups, key=lambda e: [h for h, _r in _HINTS].index(e)):
            flags = " ".join("%s %s" % (_FLAG_OF[k], v) for k, v in groups[env])
            print("  agentx env set %s %s" % (env, flags))
    if unsure:
        print("")
        print("No suggestion from the name for these. Put each in its environment (ENV) yourself:")
        for kind, value, _what in unsure:
            print("  agentx env set ENV %s %s" % (_FLAG_OF[kind], value))
    print("")
    print("Nothing is saved until you run agentx env set. The map goes in %s; commit it."
          % _display(map_path()))
    return 0


def _set(args, environ):
    env, ids = _parse_ids(args)
    if not ids:
        raise ValueError("name at least one identifier, such as --kube-context prod-us-east")
    state, m = map_state()
    if state == "damaged":
        raise ValueError(m)
    m = m or {}
    for kind, values in ids.items():
        for v in values:
            other = [e for e in where_listed(m, kind, v) if e != env]
            if other:
                raise ValueError("%s %s already in %s's list. To move it, first run: agentx env "
                                 "remove %s %s %s" % (_id_words(kind, v),
                                                      "are" if kind == "key_modes" else "is",
                                                      other[0], other[0], _FLAG_OF[kind], v))
    entry = m.setdefault(env, {})
    for kind, values in ids.items():
        entry[kind] = list(dict.fromkeys(entry.get(kind, []) + values))
    p = write_map(m)
    print("Saved in %s. %s now lists: %s." % (_display(p), env, _ids_words(m[env])))
    print("Commit the file, and teammates' calls are labelled the same way.")
    print("To check one command: agentx env check \"kubectl delete namespace web\"")
    return 0


def _remove(args, environ):
    env, ids = _parse_ids(args)
    state, m = map_state()
    if state == "damaged":
        raise ValueError(m)
    if not m or env not in m:
        raise ValueError("the environment map lists no %s" % env)
    if not ids:
        removed = [k for k, v in m.pop(env).items() if v]
        p = write_map(m)
        print("Removed %s from %s. %s" % (env, _display(p), _after_removal(removed, m, environ)))
        return 0
    for kind, values in ids.items():
        missing = [v for v in values if v not in m[env].get(kind, [])]
        if missing:
            raise ValueError("%s does not list %s %s" % (env, _KIND_WORDS[kind], missing[0]))
        m[env][kind] = [v for v in m[env].get(kind, []) if v not in values]
    p = write_map(m)
    print("Saved in %s. %s now lists: %s." % (_display(p), env,
                                             _ids_words(m[env]) or "nothing, so it was removed"))
    after = _after_removal(list(ids), m, environ)
    if after:
        print(after)
    return 0


_KIND_PLURALS = {"kube_contexts": "kube contexts", "tf_workspaces": "Terraform workspaces",
                 "aws_accounts": "AWS accounts", "aws_profiles": "AWS profiles",
                 "key_modes": "live or test keys"}


def _after_removal(kinds, env_map, environ):
    """What a call to a removed identifier now gets, by `decide`'s rules: checked as if in every
    environment while another environment lists that kind; once the last identifier of a kind
    goes, `decide` stops reading that kind, so the declared name decides."""
    left = kinds_mapped(env_map)
    aws_left = bool(left & {"aws_accounts", "aws_profiles"})
    still = [k for k in kinds if (aws_left if k.startswith("aws_") else k in left)]
    gone = [k for k in kinds if k not in still]
    said = []
    if still:
        # "Unless": another signal in the same call still decides (a live key, an AWS
        # profile's account), as `decide` reads every signal of a call.
        said.append("A call to what you removed is now checked as if it were in every environment, "
                    "unless another environment lists it or something else in the call is in "
                    "your map.")
    if gone:
        declared = declared_environment(environ)
        said.append("Your map lists no %s now, so AgentX stops reading them: a call to one takes "
                    "AGENTX_ENVIRONMENT, %s, unless something else in the call is in your map." % (
                        " or ".join(_KIND_PLURALS[k] for k in gone),
                        ("which says %s here" % declared) if declared else
                        "which is not set here, so it is checked as if it were in every environment"))
    return " ".join(said)


def _check(args, environ):
    if len(args) != 1:
        raise ValueError("Give the command in quotes: agentx env check \"terraform destroy\"")
    d = for_command(args[0], cwd=os.getcwd(), environ=environ)
    # "not named", not the list label "none": beside "checked as if it were in every
    # environment", "none" reads as a contradiction.
    print("Environment: %s" % ("not named" if label(d) == "none" else label(d)))
    print("Why: %s." % d["why"])
    if d.get("mismatch"):
        print("Note: %s." % d["mismatch"])
    if map_state()[0] == "no file":
        print("There is no environment map here, so what a command targets is not read. To "
              "start one: agentx env draft")
    return 0


def main(args, environ=None):
    """`agentx env [check | draft | set | remove]`. Returns an exit code."""
    environ = dict(os.environ if environ is None else environ)
    args = list(args or [])
    if args and args[0] in ("-h", "--help", "help"):
        print(_USAGE)
        return 0
    try:
        if not args:
            return _show(environ)
        sub, rest = args[0], args[1:]
        if sub == "check":
            return _check(rest, environ)
        if sub == "draft" and not rest:
            return _draft(environ)
        if sub == "set":
            return _set(rest, environ)
        if sub == "remove":
            return _remove(rest, environ)
    except ValueError as err:
        print(("%s" if args and args[0] == "check" else "Nothing changed: %s") % err)
        return 1
    print(_USAGE)
    return 1
