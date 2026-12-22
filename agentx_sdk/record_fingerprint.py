"""`agentx record`: save the record's fingerprint somewhere outside this machine, and check the
record against every fingerprint saved.

The record (the call ledger, and the record of blocks beside it) is tamper-evident: each change
AgentX makes is chained, so an edit made any other way shows (`chain.py`). What the chain cannot
catch on its own is a writer running as the same user who rewrites the rows and recomputes every
link. A copy of the chain's latest link kept where that writer cannot reach closes it: if the
record is rewritten, the saved fingerprint no longer matches.

    agentx record save-fingerprint --to FILE        append it to a file (keep it off this machine)
    agentx record save-fingerprint --to https://... post it to a URL (a Slack incoming webhook too)
    agentx record save-fingerprint --to agentx      keep it with your AgentX key (needs AGENTX_API_KEY)
    agentx record save-fingerprint --gateway --to FILE|URL   your gateway's record instead
    agentx record check [--from FILE|agentx] [--gateway]

Nothing runs on its own: schedule `save-fingerprint` daily (cron, Task Scheduler). Before saving,
the record is checked, and so are the fingerprints it noted as saved (its own list, which the same
writer can clear, not the outside copy): a record that no longer matches one of those is never
given a new one. Never a value: a fingerprint is a position, a hash and the record's
short id (`record_id`).
"""
import json
import os
import re
import sys
from datetime import datetime, timezone

USAGE = (
    "usage: agentx record save-fingerprint --to FILE|URL|agentx [--gateway]\n"
    "       agentx record check [--from FILE|agentx] [--gateway]\n"
    "\n"
    "  save-fingerprint  Save the record's fingerprint outside this machine: a\n"
    "                    file (on storage the agent cannot write), a URL that\n"
    "                    takes a POST (your Slack incoming webhook), or `agentx`\n"
    "                    to keep it with your AgentX key. Run it daily.\n"
    "  check             Check the record against every fingerprint saved.\n"
    "                    --from reads them from the outside copy itself.\n"
    "  --gateway         Your gateway's record (it needs AGENTX_API_KEY), not\n"
    "                    this machine's.\n")

# `ledger:N:HASH` (this machine's call ledger), `incidents:N:HASH` (a record of blocks, here or on
# a gateway). The hash is the link's hex, 8 to 64 characters. A saved one ends in `@` and which
# record it is: `@` and 8 hex for a record on this machine (`record_id`), `@gateway` for your
# gateway's, so one key or one file can hold several records' fingerprints and each is checked
# against its own. One with no `@` (the evidence file's `record_head`) is read
# as this record's, as before.
CODE_RE = re.compile(r"\b(ledger|incidents):([0-9]{1,12}):([0-9a-fA-F]{8,64})(?:@([0-9a-f]{8}|gateway))?\b")
_TAGS = ("ledger", "incidents")
GATEWAY = "gateway"


def record_id(started):
    """8 hex naming one record: from the moment it started (`chain_anchor.started`), which a record
    keeps for its life and a record started again does not share. None when it has no start."""
    if started is None:
        return None
    import hashlib
    return hashlib.sha256(repr(float(started)).encode("ascii")).hexdigest()[:8]


def _code(tag, seq, link, rid=None):
    return "%s:%d:%s%s" % (tag, seq, link, "@" + rid if rid else "")


def _short(text):
    """`ledger:31:a1b2c3d4e5f6...@3fa9c2d1`: the position, 12 of the hash and the record, so
    several machines' fingerprints in one list can be told apart on the screen."""
    head, _, rid = text.partition("@")
    tag, _, rest = head.partition(":")
    seq, _, link = rest.partition(":")
    return "%s:%s:%s%s%s" % (tag, seq, link[:12], "..." if len(link) > 12 else "",
                             "@" + rid if rid else "")
AGENTX = "agentx"
_MAX_SENT = 50


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _value(args, flag):
    if flag not in args:
        return ""
    i = args.index(flag)
    value = args[i + 1] if i + 1 < len(args) else None
    return None if not value or value.startswith("--") else value


def _is_url(dest):
    return dest.lower().startswith(("https://", "http://"))


def _url_allowed(dest):
    """https anywhere; http only to this machine (a local receiver under test)."""
    low = dest.lower()
    return low.startswith("https://") or low.startswith(("http://localhost", "http://127.0.0.1"))


def _shown_dest(dest, api_key=""):
    """Where it went, safe to print: a URL by its host only (a webhook URL carries its secret).
    `agentx` names agentx-core.com/app only for a key the website issued (agentx_sk_h_, the rule
    team_rules uses): a gateway you run keeps it too, and /app never shows that one."""
    if dest == AGENTX:
        if (api_key or "").strip().startswith("agentx_sk_h_"):
            return "your AgentX key's record (agentx-core.com/app)"
        return "your gateway's record for this key"
    if _is_url(dest):
        from urllib.parse import urlparse
        return "%s (a URL)" % (urlparse(dest).hostname or "a URL")
    return os.path.abspath(dest)


# --- this machine's record ----------------------------------------------------------------------

def _stores():
    from .cli import _record_stores
    return [(label, path, tables, tag) for (label, path, tables), tag in zip(_record_stores(), _TAGS)]


def _read_only(path):
    import sqlite3
    from .db import read_only_uri
    return sqlite3.connect(read_only_uri(path), uri=True)


def _head_check(conn, seq, link):
    """'matches', 'rewritten', 'folded' (the record no longer holds that entry; `_settle_folded`
    says what that means) or 'missing', for one saved fingerprint against a store."""
    from . import chain
    have = chain.link_at(conn, seq)
    if have is not None:
        return "matches" if have.lower().startswith(link.lower()) else "rewritten"
    try:
        folded = conn.execute("SELECT seq FROM chain_anchor WHERE id = 1").fetchone()
    except Exception:
        folded = None
    if folded and seq <= (folded[0] or 0):
        return "folded"
    return "missing"


def _settle_folded(checks):
    """A fingerprint the record no longer holds, per record (tag): the newest one in the list is
    'unsure_old', since the record keeps the newest one SAVED until it holds HARD_AT changes and
    a rewriter can fold past it (the list may not be where the daily ones go, so the words are
    conditional); an older one is 'checked_earlier' when a newer one in the SAME list still matches,
    which says only that, never that it vouches (a writer here who holds the key can add a newer
    one); else 'too_old'. Never the record's own note of what was saved (`chain_kept`), which the
    same writer can change. `checks`: [(text, tag, seq, result)]. Returns it settled.

    The limit, said in the README: a writer who rewrites the record, makes it fold past every
    saved fingerprint and then saves a new one is not caught by a later check; one run before
    that save is. Compaction could cut only at a saved fingerprint, so the anchor itself stays
    checkable; not built."""
    out = [list(c) for c in checks]
    checked = ("matches", "rewritten", "missing", "folded")
    for tag in {c[1] for c in out}:
        mine = [c for c in out if c[1] == tag and c[3] in checked]
        if not mine:
            continue
        newest = max(c[2] for c in mine)
        for c in mine:
            if c[3] != "folded":
                continue
            if c[2] == newest:
                c[3] = "unsure_old"
            elif any(o[3] == "matches" and o[2] > c[2] for o in mine):
                c[3] = "checked_earlier"
            else:
                c[3] = "too_old"
    return [tuple(c) for c in out]


def _local_state():
    """Per store present: (label, path, tag, verify result, kept fingerprints, record id)."""
    from . import chain
    from .cli import _record_status
    out = []
    for label, path, tables, tag in _stores():
        v = _record_status(path, tables)
        if v is None:
            continue
        kept = []
        if v.get("journaled"):
            try:
                conn = _read_only(path)
                try:
                    kept = chain.kept_heads(conn)
                finally:
                    conn.close()
            except Exception:
                kept = []
        out.append((label, path, tag, v, kept, record_id(v.get("started"))))
    return out


def _check_codes(state, codes):
    """[(code, tag, seq, result)] for fingerprints (tag, record id, seq, link) against this
    machine's stores: one from another record is named, never checked against this one."""
    by_tag = {s[2]: s for s in state}
    out = []
    for tag, rid, seq, link in codes:
        text = _code(tag, seq, link, rid)
        s = by_tag.get(tag)
        if rid == GATEWAY:
            out.append((text, tag, seq, "gateway"))
            continue
        if s is None:
            # No call ledger in a folder its fingerprints name is what removing it looks like
            # (`audit --record --head` says the same, with 🚨): unsure, never a quiet pass. A
            # machine with no record of blocks is ordinary (the SDK does not chain it).
            out.append((text, tag, seq, "removed" if tag == "ledger" else "no_record"))
            continue
        v = s[3]
        if tag == "ledger" and not v.get("journaled"):
            # A call ledger whose tamper record is gone is what dropping the journal looks like
            # (a running agent does not make a new one until it restarts): never a quiet pass.
            out.append((text, tag, seq, "no_journal"))
            continue
        if rid and not s[5]:
            if not v.get("journaled"):
                # A record of blocks with no tamper record: the SDK does not chain it, so another
                # machine's fingerprint has nothing here to be checked against, and that is no fault.
                out.append((text, tag, seq, "no_record"))
                continue
            if v.get("intact") is None:
                # Could not be read: another machine's fingerprint checked against it would read
                # as a rewrite.
                out.append((text, tag, seq, "unreadable"))
                continue
            # Readable and journaled with no start, which only a hand edit leaves: checked against
            # this record, so a rewrite that also cleared the start still shows.
        elif rid and rid != s[5]:
            out.append((text, tag, seq, "other_record"))
            continue
        try:
            conn = _read_only(s[1])
            try:
                result = _head_check(conn, seq, link)
            finally:
                conn.close()
        except Exception:
            result = "unreadable"
        out.append((text, tag, seq, result))
    return _settle_folded(out)


_WORDS = {
    "matches": "still matches",
    "checked_earlier": "older than the record keeps; a newer one in this list still matches",
    "too_old": "older than the record keeps, so it cannot be checked",
    "unsure_old": ("CANNOT BE CHECKED: the record no longer holds it, and it is the newest one in "
                   "this list. The record keeps the newest one saved until it holds {hard} "
                   "changes, so if this is where your daily fingerprints go, either the agent "
                   "was that busy or the record was rewritten. If this list is an older copy (an "
                   "export folder's), check against the place your daily saves go instead"),
    "rewritten": "NO LONGER MATCHES: the record was rewritten",
    "missing": "IS MISSING: the record was rewritten or cut short",
    "no_record": "has no record here to check against",
    "removed": ("CANNOT BE CHECKED: there is no call ledger in this folder. If it was saved from "
                "this folder, the ledger was removed; if not, run the check where it was saved"),
    "no_journal": ("CANNOT BE CHECKED: the call ledger here has no tamper record. If it was saved "
                   "from this folder, its tamper record was removed; if not, run the check where "
                   "it was saved"),
    "other_record": "is from another record (another folder or machine), so it is not checked here",
    "gateway": "is your gateway's record, checked with --gateway (below)",
    "unreadable": "could not be read",
}
_BAD = ("rewritten", "missing")
_UNSURE = ("unreadable", "unsure_old", "removed", "no_journal")


def _print_checks(checks):
    from .chain import HARD_AT
    code = 0
    for text, _tag, _seq, result in checks:
        mark = "  🚨" if result in _BAD else ("  ⚠️ " if result in ("unsure_old", "removed", "no_journal") else "    ")
        _say("%s %s %s." % (mark, _short(text), _WORDS[result].replace("{hard}", format(HARD_AT, ","))))
        if result in _BAD:
            code = 3
        elif result in _UNSURE:
            code = max(code, 2)
    return code


def _none_from_this_record(state, checks):
    """Labels of the stores on this machine for which the list holds fingerprints and none is this
    record's: saved from another folder or machine, or this record was started again, which a
    rewrite can do. Said, and unsure (exit 2), so starting the record again never hides a rewrite."""
    out = []
    for label, _path, tag, v, _kept, _rid in state:
        if not v.get("journaled"):
            continue
        tagged = [c for c in checks if c[1] == tag and c[3] not in ("gateway", "no_record")]
        if tagged and all(c[3] == "other_record" for c in tagged):
            out.append(label)
    return out


# --- delivery -------------------------------------------------------------------------------------

def _deliver(dest, lines, api_key=None, gateway_url=None):
    """Send the fingerprints (`lines`: [{"fingerprint", "at"}]) to `dest`. Returns None when it
    landed, else the reason in words. Never raises."""
    try:
        if dest == AGENTX:
            import requests
            res = requests.post("%s/v1/record-fingerprints" % gateway_url.rstrip("/"),
                                json={"fingerprints": lines},
                                headers={"Authorization": "Bearer %s" % api_key}, timeout=20.0)
            if res.status_code in (401, 403):
                return "your AgentX key was not accepted (%d)" % res.status_code
            if res.status_code == 404:
                return "your gateway does not keep fingerprints yet (update it)"
            if res.status_code == 429:
                return "this AgentX key has saved as many fingerprints as a day allows; try again tomorrow"
            return None if 200 <= res.status_code < 300 else "your gateway answered %d" % res.status_code
        if _is_url(dest):
            import requests
            text = "AgentX record fingerprint%s: %s" % (
                "" if len(lines) == 1 else "s", ", ".join("%s (%s)" % (l["fingerprint"], l["at"]) for l in lines))
            res = requests.post(dest, json={"text": text, "event": "record_fingerprint", "fingerprints": lines},
                                timeout=20.0)
            return None if 200 <= res.status_code < 300 else "the URL answered %d" % res.status_code
        folder = os.path.dirname(os.path.abspath(dest))
        if not os.path.isdir(folder):
            return "the folder %s does not exist" % folder
        with open(dest, "a", encoding="utf-8") as fh:
            for l in lines:
                fh.write("%s\t%s\n" % (l["fingerprint"], l["at"]))
        return None
    except Exception as err:
        # Never the exception's text for a URL: it can carry the address, and a webhook's secret.
        return "it could not be reached" if _is_url(dest) or dest == AGENTX else str(err)


def agentx_command():
    """The agentx program by its full path, for a scheduled command: cron and Task Scheduler do not
    load the shell's PATH, so a bare `agentx` from a virtualenv or pipx install is not found there
    and the scheduled run fails with nobody watching. Quoted when the path has a space.

    The agentx that is running comes first, then PATH's: a virtualenv's agentx run by its full path
    otherwise printed the machine's other install, found first on PATH, so the scheduled command
    would have run a different version, or none."""
    import shutil
    found = _running_agentx() or shutil.which("agentx")
    if not found:
        return "agentx"
    return _quoted(found)


def _running_agentx():
    """The agentx program this process was started as, by its full path, or None: the script named
    in argv[0], else the agentx installed beside the running Python (`python -m`, a venv's Scripts
    or bin folder). Never raises."""
    import sys
    try:
        started = sys.argv[0] if sys.argv else ""
        if os.path.basename(started).lower() in ("agentx", "agentx.exe", "agentx-script.py"):
            for path in (started, started + ".exe"):
                if os.path.isfile(path):
                    return os.path.abspath(path)
        folder = os.path.dirname(os.path.abspath(sys.executable or ""))
        for name in ("agentx.exe", "agentx"):
            path = os.path.join(folder, name)
            if sys.executable and os.path.isfile(path):
                return path
    except Exception:
        pass
    return None


def _quoted(path):
    """A path as one word of a scheduled command: quoted when it has a space, or `cd My Projects`
    fails and the scheduled run never happens, with nobody told."""
    return '"%s"' % path if " " in path else path


def schedule_hint(what, args, daily=True):
    """How to run `agentx <args>` on a schedule, with agentx's full path (see `agentx_command`).
    Every path in `args` comes quoted (`_quoted`); the project folder is quoted here."""
    cmd = "%s %s" % (agentx_command(), args)
    when, cron = ("every day", "0 9 * * *") if daily else ("twice a month", "0 9 1,15 * *")
    note = "" if cmd.startswith(("/", '"', "\\")) or ":" in cmd.split(" ")[0] else (
        "\n  (use the full path to agentx there: a scheduled task does not load your PATH)")
    windows = _schtasks(args, cmd, daily)
    return ("To %s %s, schedule it: on mac or linux, crontab -e and add\n"
            "    %s cd %s && %s\n"
            "%s%s"
            % (what, when, cron, _quoted(os.getcwd()), cmd,
               "  on Windows (Task Scheduler), run this once in Command Prompt:\n    %s" % windows if windows else
               "  on Windows, a Task Scheduler task running the same command in this folder.", note))


_TASK_NAMES = {"digest": "digest", "record": "fingerprint", "evidence": "export"}


def _on_windows():
    return os.name == "nt"


def _schtasks(args, cmd, daily):
    """The Windows line for the same schedule: `schtasks /Create`, run once, with the command run
    from this folder (`cd /d`, since a task starts elsewhere). None when the task's command would
    pass the 261 characters schtasks takes; the sentence is said instead."""
    if not _on_windows():
        return None
    first = (args.split() or [""])[0]
    # The folder in the name: one name for every folder made a second project's task replace the
    # first's, and the first one's saves stopped with nobody told.
    folder = os.getcwd()
    label = re.sub(r"[^A-Za-z0-9 _.-]", "", os.path.basename(folder.rstrip("\\/")))[:40] or "folder"
    import hashlib
    # The 4 hex cover the folder AND the command, so two schedules from one folder (to agentx and to
    # a file, or two export folders) never share a name either.
    name = "AgentX %s%s, %s %s" % (_TASK_NAMES.get(first, first), " (gateway)" if "--gateway" in args else "",
                                  label, hashlib.sha256(("%s|%s" % (folder.lower(), args)).encode("utf-8"))
                                  .hexdigest()[:4])
    run = 'cmd /c cd /d "%s" && %s' % (folder, cmd)
    # Command Prompt reads & ^ % inside this line its own way (the \" escapes are schtasks', not
    # cmd's): such a path gets the sentence, never a line that breaks when pasted.
    if len(run) > 261 or any(c in folder + cmd for c in "&^%"):
        return None
    # schtasks takes one day of the month per task: every 14 days keeps "twice a month" in one line.
    return 'schtasks /Create /TN "%s" %s /ST 09:00 /TR "%s"' % (
        name, "/SC DAILY" if daily else "/SC DAILY /MO 14", run.replace('"', '\\"'))


def _schedule_hint(dest, gateway=False):
    return schedule_hint("save one", "record save-fingerprint%s --to %s" % (
        " --gateway" if gateway else "",
        AGENTX if dest == AGENTX else ("<your URL>" if _is_url(dest) else _quoted(dest))))


# --- commands -------------------------------------------------------------------------------------

def save(args, api_key, gateway_url):
    dest = _value(args, "--to")
    if not dest:
        print("agentx record save-fingerprint: --to needs a file, a URL or agentx.\n\n" + USAGE, file=sys.stderr)
        return 2
    if _is_url(dest) and not _url_allowed(dest):
        print("agentx record save-fingerprint: a URL must start with https://\n"
              "(http only to localhost).", file=sys.stderr)
        return 2
    if "--gateway" in args:
        return _save_gateway(dest, api_key, gateway_url)
    if dest == AGENTX and not api_key:
        _say("⚠️  --to agentx keeps the fingerprint with your AgentX key, and there is no "
             "AGENTX_API_KEY here. Set it, or save to a file or a URL.")
        return 1
    state = _local_state()
    if not state or not any(s[3].get("journaled") and s[3].get("head_seq") for s in state):
        _say("Nothing to save yet: this folder has no record with entries. It starts when AgentX "
             "records a call here.")
        return 1
    # The record first, then the fingerprints it noted as saved (`chain_kept`): a record that no
    # longer matches one of those is never given a new one. That note is the record's own, so this
    # stops an accident or a careless edit, not a writer who clears it (the outside check does).
    for label, _path, _tag, v, _kept, _rid in state:
        if v.get("journaled") and v.get("intact") is False:
            _say("🚨 Not saved: %s shows a change made outside AgentX. Run agentx record check." % label)
            return 3
        if v.get("intact") is None and v.get("journaled"):
            print("❌ Not saved: %s could not be read (%s)." % (label, v.get("error")))
            return 2
    earlier = [(s[2], s[5], seq, link) for s in state for seq, link, _at, _to in s[4]]
    bad = [c for c in _check_codes(state, earlier) if c[3] in _BAD]
    if bad:
        print("🚨 Not saved: the record no longer matches a fingerprint saved before.")
        _print_checks(bad)
        return 3
    # The list it is about to add to is NOT read first. Reading it was tried and failed three ways: a
    # record started again passed it, an unreadable list skipped it, and a list saved to less often
    # than another was refused for good. The README states the limit instead: a save made after a
    # rewrite covers it; a check run before that save shows it.
    at = _now()
    lines = [{"fingerprint": _code(tag, v["head_seq"], v["head_link"], rid), "at": at}
             for _label, _path, tag, v, _kept, rid in state if v.get("journaled") and v.get("head_seq")]
    why = _deliver(dest, lines, api_key, gateway_url)
    if why:
        print("❌ Not saved to %s: %s." % (_shown_dest(dest, api_key), why))
        return 1
    _note_kept(state, dest)
    print("Saved the record's fingerprint to %s:" % _shown_dest(dest, api_key))
    for l in lines:
        print("    %s" % l["fingerprint"])
    if dest not in (AGENTX,) and not _is_url(dest) and _inside(os.path.abspath(dest), os.getcwd()):
        _say("⚠️  That file is inside this project, where the agent can write. Keep the copy "
             "somewhere it cannot reach, or it cannot show a rewrite.")
    if _is_url(dest):
        # A Slack webhook cannot be read back: the check reads the fingerprints from any text, so the
        # messages that URL received, saved as a file, will do.
        _say("To check the record against it later, save what that URL received (a channel's "
             "messages will do) as a file, then:")
        print("    agentx record check --from <that file>")
    else:
        print("To check the record against it later:\n    agentx record check --from %s"
              % (AGENTX if dest == AGENTX else _quoted(dest)))
    print(_schedule_hint(dest))
    return 0


def _inside(path, folder):
    try:
        return os.path.commonpath([os.path.abspath(folder), path]) == os.path.abspath(folder)
    except ValueError:
        return False


def _note_kept(state, dest):
    """Note each saved fingerprint in its store, so the record keeps its entry and `check` reads
    them. Best effort: a store that cannot be written keeps the copy outside all the same."""
    import sqlite3
    from . import chain
    label = AGENTX if dest == AGENTX else ("url" if _is_url(dest) else "file")
    for _label, path, _tag, v, _kept, _rid in state:
        if not (v.get("journaled") and v.get("head_seq")):
            continue
        try:
            conn = sqlite3.connect(path, timeout=5)
            try:
                chain.keep_head(conn, v["head_seq"], v["head_link"], label)
                conn.execute("DELETE FROM chain_kept WHERE seq NOT IN (SELECT seq FROM chain_kept "
                             "ORDER BY seq DESC LIMIT ?)", (_MAX_SENT,))
                conn.commit()
            finally:
                conn.close()
        except Exception:
            pass


def _read_codes(source, api_key, gateway_url):
    """[(tag, record id or None, seq, link)] from a file of saved fingerprints or from your AgentX
    key's record, or a reason in words (str) when they could not be read."""
    if source == AGENTX:
        if not api_key:
            return "there is no AGENTX_API_KEY here to read them with"
        try:
            import requests
            res = requests.get("%s/v1/record-fingerprints" % gateway_url.rstrip("/"),
                               headers={"Authorization": "Bearer %s" % api_key}, timeout=20.0)
        except Exception:
            return "your gateway could not be reached"
        if res.status_code != 200:
            return "your gateway answered %d" % res.status_code
        try:
            text = "\n".join(str(f.get("fingerprint") or "") for f in res.json().get("fingerprints") or [])
        except Exception:
            return "your gateway's answer could not be read"
    else:
        try:
            with open(source, encoding="utf-8") as fh:
                text = fh.read()
        except OSError as err:
            return "%s could not be read (%s)" % (source, err.strerror or err)
    seen, out = set(), []
    for tag, seq, link, rid in CODE_RE.findall(text):
        key = (tag, rid or None, int(seq), link.lower())
        if key not in seen:
            seen.add(key)
            out.append(key)
    return out


def check(args, api_key, gateway_url):
    source = _value(args, "--from")
    if source is None:
        print("agentx record check: --from needs a file or agentx.\n\n" + USAGE, file=sys.stderr)
        return 2
    if "--gateway" in args:
        return _check_gateway(source, api_key, gateway_url)
    state = _local_state()
    print("\nTHE RECORD AND ITS SAVED FINGERPRINTS")
    print("=" * 75)
    code = 0
    if not state:
        print("  No record in this folder.")
        return 1
    for label, _path, _tag, v, _kept, _rid in state:
        if not v.get("journaled"):
            print("  %s: no tamper record yet." % label)
        elif v.get("intact") is None:
            print("  %s: could not be read (%s)." % (label, v.get("error")))
            code = 2
        elif v.get("intact"):
            print("  %s: intact." % label)
        else:
            _say("  🚨 %s: a change made outside AgentX shows. Details: agentx audit --record" % label)
            code = 3
    if source:
        codes = _read_codes(source, api_key, gateway_url)
        if isinstance(codes, str):
            print("  ❌ The saved fingerprints could not be read: %s." % codes)
            return max(code, 2)
        where = "your AgentX key's record" if source == AGENTX else source
        if not codes:
            print("  No fingerprint found in %s." % where)
            return max(code, 1)
        print("  %d saved fingerprint%s, from %s:" % (len(codes), "" if len(codes) == 1 else "s", where))
    else:
        codes = [(s[2], s[5], seq, link) for s in state for seq, link, _at, _to in s[4]]
        if not codes:
            print("  No fingerprint saved from this folder yet. To save one:")
            print("      agentx record save-fingerprint --to <file or URL>")
            return code
        print("  %d fingerprint%s saved from this folder:" % (len(codes), "" if len(codes) == 1 else "s"))
    checks = _check_codes(state, codes)
    code = max(code, _print_checks(checks))
    none_here = _none_from_this_record(state, checks) if source else []
    # Still unsure (exit 2) when this record notes none saved: a record started again notes none
    # either, and a scheduled check must not read that as nothing to check. Said, with the step
    # for a machine that never saved one (a teammate's, on a shared key).
    for label in none_here:
        _say("  ⚠️  None of these fingerprints is of this folder's %s. If they were saved here, "
             "it was started again since, which a rewrite can do; if they were saved in another "
             "folder or machine, run the check there." % label.lower())
        kept_here = any(s[4] for s in state if s[0] == label)
        if not kept_here:
            _say("  This folder's %s notes no fingerprint saved from it. If none ever was (a "
                 "teammate's machine on a shared key), save one here, and the check reads it "
                 "from then on:" % label.lower())
            print("      agentx record save-fingerprint --to %s" % _quoted(source))
        code = max(code, 2)
    # Some are of other records: which one is this folder's, and since when, so a person can tell
    # a second machine from this record started again (the id alone cannot: the same writer can
    # change it, and then save a fingerprint of the new record).
    for label, _path, tag, v, _kept, rid in state:
        if not rid or not any(c[1] == tag and c[3] == "other_record" for c in checks):
            continue
        started = datetime.fromtimestamp(v["started"], timezone.utc).strftime("%Y-%m-%d")
        _say("  This folder's %s is record %s, started %s.%s" % (
            label.lower(), rid, started, "" if label in none_here else (
                " If one of the other records was this folder's own, this one was started again "
                "since, which a rewrite can do.")))
    if any(c[3] == "gateway" for c in checks):
        print("  To check your gateway's record against them:")
        print("      agentx record check --gateway --from %s" % _quoted(source or "<that file>"))
    if not source:
        _say("  That is the list this record keeps. To check against your outside copy itself, add "
             "--from <that file>.")
    print("  This detects changes; it does not prevent them.")
    return code


def _say(line):
    """One line of prose at the house width (75), hanging under its own text."""
    from .digest import _for_terminal
    print(_for_terminal(line))


# --- the gateway's record -------------------------------------------------------------------------

def _gateway_evidence(api_key, gateway_url, head=None):
    """(document, None) from GET /v1/evidence, or (None, reason in words)."""
    if not api_key:
        return None, "there is no AGENTX_API_KEY here, so there is no gateway to ask"
    try:
        import requests
        res = requests.get("%s/v1/evidence" % gateway_url.rstrip("/"),
                           params={"file": "1", **({"head": head} if head else {})},
                           headers={"Authorization": "Bearer %s" % api_key}, timeout=30.0)
    except Exception:
        return None, "your gateway could not be reached"
    if res.status_code in (401, 403):
        return None, "your AgentX key was not accepted (%d)" % res.status_code
    try:
        doc = res.json()
    except ValueError:
        doc = None
    if res.status_code != 200 or not isinstance(doc, dict):
        return None, "your gateway answered %d" % res.status_code
    return doc, None


def _save_gateway(dest, api_key, gateway_url):
    if dest == AGENTX:
        print("agentx record save-fingerprint: your gateway's record already lives with AgentX; save its "
              "fingerprint to a file or a URL of yours.", file=sys.stderr)
        return 2
    doc, why = _gateway_evidence(api_key, gateway_url)
    if why:
        print("❌ Not saved: %s." % why)
        return 1
    head = doc.get("record_head")
    if not head:
        print("Nothing to save yet: your gateway's record has no entry for this key.")
        return 1
    if doc.get("record_intact") is False:
        print("🚨 Not saved: your gateway's record shows a change made outside AgentX.")
        return 3
    # `@gateway`: a local check leaves it to --gateway, and --gateway leaves this machine's alone,
    # though both can sit in one file.
    saved = "%s@%s" % (head, GATEWAY)
    lines = [{"fingerprint": saved, "at": _now()}]
    why = _deliver(dest, lines)
    if why:
        print("❌ Not saved to %s: %s." % (_shown_dest(dest), why))
        return 1
    print("Saved your gateway's record fingerprint to %s:\n    %s" % (_shown_dest(dest), saved))
    if _is_url(dest):
        _say("To check it later, save what that URL received (a channel's messages will do) as a "
             "file, then:")
        print("    agentx record check --gateway --from <that file>")
    else:
        print("To check it later:\n    agentx record check --gateway --from %s" % _quoted(dest))
    print(_schedule_hint(dest, gateway=True))
    return 0


def _check_gateway(source, api_key, gateway_url):
    if not source or source == AGENTX:
        print("agentx record check --gateway: --from needs the file you saved your gateway's "
              "fingerprints to.", file=sys.stderr)
        return 2
    codes = _read_codes(source, api_key, gateway_url)
    if isinstance(codes, str):
        print("❌ The saved fingerprints could not be read: %s." % codes)
        return 2
    # The gateway's own (`@gateway`), and one with no `@` (copied from an evidence file); never one
    # of this machine's records of blocks (`@` and its id), which only names the same tag.
    codes = [c for c in codes if c[0] == "incidents" and c[1] in (None, GATEWAY)]
    if not codes:
        print("No gateway fingerprint (incidents:N:HASH@gateway) found in %s." % source)
        return 1
    # A folded one stays "too_old" here: the gateway keeps no saved fingerprint's entry when it
    # trims (its record is out of reach of the agent's machine), so a busy tenant folds one at
    # 60,000 changes, and the 180,000 rule of this machine's record would be a false alarm.
    words = {"matches": "matches", "rewritten": "rewritten", "too_old": "too_old", "missing": "missing"}
    checks = []
    for tag, rid, seq, link in codes:
        doc, why = _gateway_evidence(api_key, gateway_url, head=_code(tag, seq, link))
        if why:
            print("❌ %s." % why[0].upper() + why[1:])
            return 2
        result = ((doc.get("record_head_check") or {}).get("result")) if isinstance(doc, dict) else None
        checks.append((_code(tag, seq, link, rid), tag, seq, words.get(result, "unreadable")))
    print("\nYOUR GATEWAY'S RECORD AND ITS SAVED FINGERPRINTS")
    print("=" * 75)
    code = _print_checks(checks)
    print("  This detects changes; it does not prevent them.")
    return code


# --- the monthly export ---------------------------------------------------------------------------

def _export_folder(root, prefix):
    if not root:
        return None, "--export needs a folder"
    if not os.path.isdir(root):
        return None, "the folder %s does not exist" % os.path.abspath(root)
    folder = os.path.join(root, "%s-%s" % (prefix, datetime.now().strftime("%Y-%m-%d")))
    n = 2
    while os.path.exists(folder):
        folder = os.path.join(root, "%s-%s-%d" % (prefix, datetime.now().strftime("%Y-%m-%d"), n))
        n += 1
    os.makedirs(folder)
    return folder, None


def export_local(root):
    """`agentx evidence --export FOLDER`: the evidence file, every call row the ledger holds (the
    same shape the ledger keeps, never a value) and the record's fingerprint, in a dated folder
    inside FOLDER, so the record outlives the ledger's 30 days. The opt-in run file (values, tasks,
    replies) is not copied. Returns the exit code."""
    from . import db, evidence
    try:
        folder, why = _export_folder(root, "agentx-export")
    except OSError as err:
        folder, why = None, str(err.strerror or err)
    if why:
        print("agentx evidence: could not export: %s." % why, file=sys.stderr)
        return 2
    try:
        doc = evidence.build()
        with open(os.path.join(folder, "evidence.json"), "w", encoding="utf-8") as fh:
            fh.write(evidence._escape_c1(json.dumps(doc, indent=2, ensure_ascii=False)) + "\n")
        rows = 0
        with open(os.path.join(folder, "calls.jsonl"), "w", encoding="utf-8") as fh:
            for row in db.iter_call_rows():
                fh.write(json.dumps(row, default=str) + "\n")
                rows += 1
        codes = [_code(s[2], s[3]["head_seq"], s[3]["head_link"], s[5]) for s in _local_state()
                 if s[3].get("journaled") and s[3].get("head_seq")]
        with open(os.path.join(folder, "fingerprint.txt"), "w", encoding="utf-8") as fh:
            fh.write("".join("%s\t%s\n" % (c, _now()) for c in codes))
    except Exception as err:
        # A locked or damaged ledger part-way: a dated folder holding half an export would read as a
        # whole one, so it goes, and a scheduled run exits non-zero.
        import shutil
        shutil.rmtree(folder, ignore_errors=True)
        print("agentx evidence: could not export: %s. Nothing was kept; run it again."
              % (getattr(err, "strerror", None) or err), file=sys.stderr)
        return 2
    print("Exported to %s: the evidence file, %d call row%s and the record's fingerprint."
          % (folder, rows, "" if rows == 1 else "s"))
    # The record keeps 30 days or 10,000 rows: a monthly run loses the 31st day, and a busy agent
    # passes 10,000 rows sooner.
    _say("The record keeps 30 days or 10,000 rows, whichever comes first: export within that, and "
         "more often for a busy agent.")
    print(schedule_hint("export it", "evidence --export %s" % _quoted(os.path.abspath(root)), daily=False))
    return 0


def export_gateway(root, api_key, gateway_url):
    """`agentx evidence --gateway --export FOLDER`: the evidence file your gateway builds, in a
    dated folder inside FOLDER. Returns the exit code."""
    doc, why = _gateway_evidence(api_key, gateway_url)
    if why:
        print("❌ Not exported: %s." % why)
        return 1
    try:
        folder, why = _export_folder(root, "agentx-gateway-export")
    except OSError as err:
        folder, why = None, str(err.strerror or err)
    if why:
        print("agentx evidence: could not export: %s." % why, file=sys.stderr)
        return 2
    from . import evidence
    try:
        with open(os.path.join(folder, "evidence.json"), "w", encoding="utf-8") as fh:
            fh.write(evidence._escape_c1(json.dumps(doc, indent=2, ensure_ascii=False)) + "\n")
    except Exception as err:
        # As `export_local`: a half-written file in a dated folder reads as a whole export.
        import shutil
        shutil.rmtree(folder, ignore_errors=True)
        print("agentx evidence: could not export: %s. Nothing was kept; run it again."
              % (getattr(err, "strerror", None) or err), file=sys.stderr)
        return 2
    print("Exported your gateway's evidence file to %s." % folder)
    if doc.get("record_head"):
        print("Its record fingerprint: %s" % doc["record_head"])
    print(schedule_hint("export it", "evidence --gateway --export %s" % _quoted(os.path.abspath(root)),
                        daily=False))
    return 0


def main(args, api_key="", gateway_url=""):
    args = list(args or [])
    sub = args[0] if args else ""
    if sub == "save-fingerprint":
        return save(args[1:], api_key, gateway_url)
    if sub == "check":
        return check(args[1:], api_key, gateway_url)
    print(USAGE, file=sys.stderr if sub not in ("-h", "--help", "help") else sys.stdout)
    return 0 if sub in ("-h", "--help", "help") else 2
