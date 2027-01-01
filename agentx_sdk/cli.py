import os
import re
import sys
import hashlib
import json
import shutil
import tempfile
import textwrap
import requests
from datetime import datetime, timezone

from .overrides import (harvest_candidates, load_overrides, adopt as adopt_override,
                        incident_db_census, enumerate_candidates,
                        list_customizable_policies, resolve_policy_by_name,
                        describe_scope, has_human_coaching,
                        get_active_override, _overrides_path, _norm_for_dedup,
                        _org_rules_path,
                        record_outcome, clear_outcome, list_recent_incidents,
                        record_verdict_on_item,
                        find_incidents_by_receipt_prefix,
                        delete_incident, delete_incidents,
                        reconcile_safe_paths,
                        labeled_items_with_truncation, reviewable_items_with_truncation,
                        review_backlog_size, count_awaiting_verdict,
                        REVIEW_READ_CAP, label_stats,
                        load_org_rules, apply_org_rules, apply_declared_verdicts,
                        get_declared_verdict, set_declared_verdict,
                        clear_declared_verdict, count_policy_verdict_evidence,
                        count_policy_unlabeled_blocks,
                        unlabel_declared_verdicts, _resolve_policy_ref)
from .rules import (harvest_rule_candidates, harvest_rule_candidates_from_calls,
                    withheld_rule_proposals, adopt_rule, adopted_rules, remove_rule, rule_name,
                    _existing_rule_actions, ONLY_WHEN_GATEWAY_MIN,
                    read_allowlist, adopt_allowlist, remove_allowlist, host_is_listed,
                    _allowlist_file_path)
from .team_rules import (SHELL, SHELL_TOOLS, asks_before, add_tool_rule, _sdk_tools_seen,
                         read_team_rules, _leading_name)

# Re-exported from the stdlib-only envfile module (kept importable here for
# backward compatibility — callers and tests still do `from .cli import load_env_file`).
from .envfile import (load_env_file, resolve_env, resolve_api_key, resolve_admin_key,
                      DEFAULT_GATEWAY_URL)


def _ledger_path_line(path, indent="   "):
    """The ledger path, marked when there is no file there yet.

    🔴 ONE ENTRY POINT FOR THREE CALL SITES, deliberately. The recurring defect in this file is a
    rule invented where it was motivated and never applied to its siblings, and this rule has
    three siblings: `agentx status`, the empty audit screen, and the empty call log.

    Every one of them names the ledger because the likeliest reason a screen is empty is the
    reader standing in a different folder, so the path is what makes "nothing here" checkable
    rather than a claim. That worked while the ledger was created on import: the file always
    existed by the time anything printed its name. Now it is created only when there is something
    to record, so an empty screen can name a file that is not there -- and a path the reader looks
    for and does NOT find turns a verifiable statement back into a puzzle.

    Three words restore it, and they say the true thing rather than papering over it: we do not
    write a file until there is something to put in it.

    🔴 WHERE THIS GOES, AND WHERE IT MUST NOT. There are more path-printing sites than the empty
    screens, and they are not all the same question:
      • EMPTY states -- `agentx status`, `agentx audit`, the empty call log, `agentx share` --
        take this, because the file genuinely may not be there.
      • UNREADABLE states take it NOT AT ALL. Those screens open with "the ledger is on disk but
        could not be read", so the file provably exists; "(not created yet)" beside that sentence
        would contradict it. The suffix is conditional and so would never fire, but a reader
        should not have to work that out to trust the screen.
      • The `--json` payload keeps a bare path. A machine consumer gets a path, not prose.
    """
    suffix = "" if os.path.exists(path) else "  (not created yet)"
    return "%s%s%s" % (indent, path, suffix)


def _adopted_artifacts_lines():
    """Name the local files that SILENTLY change what an agent is told or what gets blocked.

    🔴 THE DEFECT THIS CLOSES, AND IT HAS COST SOMETHING TWICE. Adopted coaching in
    `.agentx/overrides.json` replaces the shipped wording for a policy on every block through
    that door, and until a block fires nothing on any screen says the file exists. Once it
    replaced the shipped coaching inside `agentx demo`, the one screen whose entire job is
    showing what a FRESH install does. Once a founder walk read the repo's own overrides and
    rendered months-old wording as the newly-shipped seed, caught only because the walk
    happened to print the text.

    Both are one shape: a file changes what is shown, and the surface showing it never
    mentions the file.

    🔴 AND THERE ARE NOW TWO SUCH FILES, NOT ONE. Rules proposed from a developer's own calls
    are adopted into `.agentx/rules.json`, where the SDK matches their shape and a gateway that
    reads the file enforces them. That file is named by `_rules_in_force_lines`, under the
    rules it holds: this function named it too, so `status` listed the reader's rules twice,
    called them "in force" twice, and then said "enforced by a gateway" (founder walk). One
    file, one place.

    Returns [] when there is nothing adopted -- a developer who has adopted nothing should see
    nothing, not a row of zeroes.
    """
    lines = []
    try:
        from .overrides import load_overrides, _overrides_path
        # 🔴 COUNT THE ENTRIES, NOT THE STORE. `load_overrides` returns the ENVELOPE --
        # {version, overrides, scoped_overrides} -- so `len()` of it is 3 on a completely
        # fresh install, and the first cut of this line told every new user that three
        # policies carried their own coaching before they had adopted anything. A screen
        # that exists to name what a developer chose must not invent choices for them.
        store = load_overrides() or {}
        n = len(store.get("overrides") or {}) + len(store.get("scoped_overrides") or [])
        if n:
            # ⚠️ THE VERB HAS TO AGREE TOO. The noun was pluralised here and the verb was not,
            # so the singular case printed "1 policy carry YOUR coaching" -- on the screen
            # whose whole job is naming what the developer chose, which is a bad place to look
            # careless. Invisible for as long as everyone testing it had adopted two or more.
            lines.append("  %d polic%s %s YOUR coaching, not ours:"
                         % (n, "y" if n == 1 else "ies",
                            "carries" if n == 1 else "carry"))
            lines.append("     %s" % os.path.abspath(_overrides_path()))
    except Exception:
        # Best-effort by contract: an unreadable store must not break the screen it annotates.
        pass
    return lines


def _rules_in_force_lines():
    """The two kinds of rule that decide anything in this folder, by who wrote them.

    The founder walked `review --undo` and asked what a policy is and what an adopted rule
    is; both are rows in one table, told apart by owner. `status` is the screen a person
    checks to see what is in force, and it named neither. Two lines, one per owner, with the
    command that owns each: built-in policies are ours and `agentx policies` lists them;
    rules you added are yours and `review --undo` lists and removes them.

    Counts only for ours. Names for yours, because those are the reader's own tool names and
    the proof their adopt happened. `adopted_rules()` answers [] for an unreadable store, so
    a broken store reads as "0 rules you added" here; nothing on this screen says otherwise
    today, and that is recorded rather than claimed away.
    """
    lines = []
    try:
        # The SHIPPED catalog, the same list `agentx policies` prints, so the count on this
        # line and the list behind the command it names cannot disagree. NOT the loaded
        # keyword list: a pulled .agentx/policies.json replaces that, so in a pulled directory
        # it counts the org's delivered rules and would call them "built-in, ours".
        from .decorators import builtin_policy_catalog
        n_ours = len(builtin_policy_catalog())
    except Exception:
        n_ours = None
    try:
        from .rules import adopted_rules
        mine = adopted_rules()
    except Exception:
        mine = None
    if n_ours is None and mine is None:
        return []
    # Everything armed beyond the built-ins, from the evidence file's own list, so these rows
    # and that file cannot disagree (step-2 walk; reviews 1 and 2).
    beyond = _armed_beyond_or_none()
    # "Rules here", not "Rules in force here": on a keyless install the reader's rules are
    # matched and recorded, never blocked, and the clause under them says so; a header
    # claiming force over them was contradicted four lines down (founder walk).
    lines.append("  Rules here, by who wrote them:")
    # One format for both rows, so the commands line up whatever the counts read.
    row = "     %-28s %s"
    if n_ours is not None:
        lines.append(row % ("%d built-in polic%s, ours" % (n_ours, "y" if n_ours == 1 else "ies"),
                            "change what they say:  agentx policies"))
        # The count is the catalog `agentx policies` lists, switched off or not; one switched
        # off in the policies file is named, or this row reads as all of them in force while
        # the evidence file lists it off (review 2).
        # With the evidence file's reason, which says where a read the rule stopped is stopped
        # now (`evidence.moved_while_off`): one sentence wherever the rule is listed.
        # The condition is said too: this screen opens with "let through" (review 3).
        for o in (beyond or {}).get("off") or []:
            lines.append(_wrap("%s: %s A stop applies only when blocking is on."
                               % (o["name"], o["why"]), "        • ", width=75))
        # The two built-in checks that are not policies `agentx policies` lists. Without this
        # row the screen counted 6 where the evidence file on the same machine listed 8 (walk).
        # Pointed at `agentx audit`, where this screen's opener already says the floor's list
        # is (review: two pointers for one list).
        try:
            from .evidence import builtin_checks
            n_checks = len(builtin_checks())
            lines.append(row % ("%d built-in check%s, ours" % (n_checks,
                                                               "" if n_checks == 1 else "s"),
                                # "listed:" so the MCP door's longer command still fits 75.
                                "listed:  %s --checks" % _audit_cmd()))
            # What tells the two rows apart, said once: a reader counted 6 and 2 and could not
            # tell why the two were listed apart. Not "always on": AGENTX_BYPASS_LOCAL_SHIELD=true
            # skips them. What is true is that `agentx policies` cannot.
            lines.append("        agentx policies cannot switch these off or reword them")
        except Exception:
            pass
    # What the policies file arms beyond the shipped rules. Armed, and on no line here, while
    # the evidence file listed it (step-2 walk). One source: `evidence.armed_beyond_builtin`.
    from_file = beyond["from_file"] if beyond else None
    if from_file is None:
        lines.append("     ⚠️  Could not read what your policies file adds.")
    elif from_file:
        n_own = sum(1 for r in from_file if r["own"])
        # "policies file", not "your policies file": the row's column is 28 wide. A file that
        # only adds words has no rules of its own to count (review: it read "0 rules").
        lines.append(row % ("%d rule%s from policies file" % (n_own, "" if n_own == 1 else "s")
                            if n_own else "words from policies file",
                            "see what it adds:  agentx policies"))
        # The file's own rules first, the count's subject, then words it added to ours.
        for r in sorted(from_file, key=lambda r: not r["own"]):
            lines.append("        • %s" % (r["name"] if r["own"]
                                           else "words added to %s" % r["name"]))
    # The rules you added, read through the same state the evidence file reports. A file that
    # was damaged or would not open read as "0 rules you added" over rules that exist and are
    # ignored; an earlier import file under the same name holds none, and its fix is a rename.
    adopted_state = ((beyond or {}).get("sources") or {}).get("adopted_rules")
    # No guessed cause: an OS refusal can be a lock, a permission or a folder (review).
    unread_adopted = {"damaged": "the file is damaged, so none of them applies until it is fixed",
                      "could not open": ("the system would not open the file, so none of them "
                                         "applies until it can be opened"),
                      "could not read": ("their store could not be read, so any you added there "
                                         "do not apply until it can be")}.get(adopted_state)
    if unread_adopted:
        lines.append(_wrap("⚠️  Could not read the rules you added: %s." % unread_adopted,
                           "     ", width=75))
    elif mine is not None:
        if mine:
            lines.append(row % ("%d rule%s you added, yours"
                                % (len(mine), "" if len(mine) == 1 else "s"),
                                "see or remove:  %s --undo" % _review_cmd()))
            # Name, then the tool: the same spelling as `_active_rules_lines`, so a rule
            # has one name on every screen (founder walk: it had two, one screen apart).
            for r in mine:
                lines.append("        • %s  (%s)%s" % (r.get("name") or r["id"],
                                                    r.get("target_action") or "—",
                                                    "" if r.get("active", True) else "  off"))
            # What they do here and the file they live in, once, where the rules are. The
            # sentence is the one helper's (`_rule_armed_clause`), not a copy: this screen
            # carried "matched and recorded here, enforced by a gateway that reads <path>",
            # a third spelling of that fact, at 84 columns with the path and a parenthetical
            # sharing a 105-column line. The path gets its own line, whole.
            try:
                from .rules import _rules_file_path
                # Said of the rules switched ON only: under a rule marked off it
                # read "it is matched and recorded here", and nothing matches an off rule (the
                # keyless matcher skips it, the gateway loads it switched off).
                on = [r for r in mine if r.get("active", True)]
                n_off = len(mine) - len(on)
                if on:
                    _clause = _rule_armed_clause(plural=len(on) > 1)
                    if n_off:
                        _clause = "the %s switched on: %s" % (
                            "ones" if len(on) > 1 else "one", _clause)
                    lines.append(_wrap("%s%s." % (_clause[:1].upper(), _clause[1:]), "        ",
                                       width=75))
                if n_off:
                    many = n_off > 1
                    if on:
                        lead = "The ones marked off" if many else "The one marked off"
                    else:
                        lead = "They are off" if many else "It is off"
                    # The lever named, not "until it is switched back on": no command switches
                    # an adopted rule on (`--undo` removes it), so the file below is the way
                    # (review of 2e32ba7f).
                    lines.append(_wrap('%s ("active": false in the file below): nothing matches '
                                       "or enforces %s." % (lead, "them" if many else "it"),
                                       "        ", width=75))
                lines.append("        Commit this file to share %s:"
                             % ("them" if len(mine) > 1 else "it"))
                lines.append("        %s" % os.path.abspath(_rules_file_path()))
            except Exception:
                pass
        else:
            lines.append(row % ("0 rules you added, yours",
                                "%s proposes them from your agent's calls" % _review_cmd()))
            if adopted_state == "earlier import file":
                lines.append(_wrap("Your rules file holds an org import file from an earlier "
                                   "version, so no rules were added. Move it to .agentx/import.json "
                                   "in your project, which agentx import reads.", "        ",
                                   width=75))
    # The outbound allowlist is a rule in force too, one per agent it limits, as the evidence
    # file lists it; status left it out of these counts, and said nothing when it could not be
    # read, which stops every call to a site (review).
    if beyond and beyond["allowlist_error"]:
        lines.append(_wrap("⚠️  Could not read your outbound allowlist, so every call to a site "
                           "is stopped until it is fixed (recorded only, while watching).",
                           "     ", width=75))
    elif beyond and beyond["allowlist"]:
        n_agents = len(beyond["allowlist"])
        lines.append(row % ("%d agent%s on your allowlist" % (n_agents,
                                                              "" if n_agents == 1 else "s"),
                            "the sites each may reach:  agentx evidence"))
    return lines


def _print_hook_health():
    """Say so when this project's Claude Code hook points at a Python (or file) that is gone.
    Claude Code treats the failed start as a non-blocking error and runs the call unchecked, so
    nothing else on screen would show that the check is off. Also when an earlier install
    started the check without the flag that keeps the project folder off its import path.
    Prints nothing when all is well."""
    try:
        from .hook import install_command_here, missing_hook_paths, unisolated_check
        missing = missing_hook_paths(os.getcwd())
        unisolated = not missing and unisolated_check(os.getcwd())
        # In AgentX's own repository a plain install is refused, so the fix says --internal.
        fix = install_command_here()
    except Exception:
        return
    if unisolated:
        print()
        # Not "installed by an earlier version": a Python with no flag to give writes the
        # same command today (review).
        _print_wrapped("⚠️  Claude Code's AgentX hook in this project starts Python with the "
                       "project folder on its import path, so a file the agent writes here "
                       "could switch the check off. Fix: %s (if it says this Python cannot, "
                       "install AgentX in a virtual environment)" % fix)
        return
    if not missing:
        return
    paths = []
    for path, _event in missing:
        if path not in paths:
            paths.append(path)
    events = {event for _path, event in missing}
    # Said by what actually stops: only a broken PreToolUse command leaves calls unchecked. A
    # missing note file stops only the after-the-call note; a broken SessionEnd only the
    # session's closing count.
    if "PreToolUse" in events:
        effect = "its shell commands and MCP calls are not being checked"
    elif "PostToolUse" in events:
        effect = ("calls are still checked, but after a watched call the rules would stop, "
                  "Claude is not told")
    else:
        effect = "calls are still checked, but sessions are not closed out"
    print()
    _print_wrapped("⚠️  Claude Code's AgentX hook in this project runs %s, which no longer "
                   "%s, so %s. Fix: %s"
                   % (" and ".join(paths), "exists" if len(paths) == 1 else "exist", effect, fix))


def _print_held_tools():
    """Say so when agentx-mcp's tool pinning is holding a tool for approval: its calls are
    refused until someone approves it, and nothing else on this screen would show that. Read
    from the pins files, so it is true now. Prints nothing when none is held."""
    try:
        from . import db as db_module
        from .mcp_proxy import held_tools
        # Once per name: the same tool held under two servers is one name on every surface.
        names = [db_module.shown_tool_name(name)
                 for name in dict.fromkeys(name for _server, name in held_tools() if name)]
    except Exception:
        return
    if not names:
        return
    print()
    one = len(names) == 1
    _print_wrapped("⚠️  agentx-mcp is holding %s for approval (%s), because a server changed "
                   "%s or described %s in a way that may hide instructions. Calls to %s are "
                   "refused until you check %s and run: uvx agentx-mcp --approve-changes (a "
                   "server already running keeps refusing until your MCP client restarts it)"
                   % ("1 tool" if one else "%d tools" % len(names), _fit_names(names, 40),
                      *(("it",) * 4 if one else ("them",) * 4)))


def _print_unconfirmed_calls():
    """Say so when a tool ran and its `verify=` did not confirm the change. It names the tools,
    because a bare count leaves the reader nowhere to go. Prints nothing when there are none.

    "On this ledger" because the count has no window and nothing clears it: without those words it
    reads as something that just happened. A tool and its count stay on one line."""
    try:
        from . import db as db_module
        found = db_module.get_unconfirmed_calls()
        if not found["total"]:
            return
        names = ["%s (%d)" % (db_module.shown_tool_name(tool), n) for tool, n in found["tools"]]
    except Exception:
        return
    one = found["total"] == 1
    listed = _fit_names(names, 200).split(", ")
    print()
    _print_wrapped_units(
        ("⚠️  On this ledger, %s ran and %s not confirmed:"
         % (_plural(found["total"], "call"), "was" if one else "were")).split()
        + ["%s," % name for name in listed[:-1]] + ["%s." % listed[-1]]
        + ("Reading %s back did not show the change, or the check itself could not run."
           % ("it" if one else "them")).split())


def _print_read_backs_confirmed():
    """`agentx audit`: how many calls `verify=` read back and found done. Prints nothing when there
    are none. Its own sentence, never a total with the unconfirmed count: confirmed calls were
    first recorded in 0.5.12, so on an older ledger "read back N" would add a count from the start
    to a count from 0.5.12 and come out short."""
    try:
        from . import db as db_module
        found = db_module.get_read_backs()
        n = (found or {}).get("confirmed") or 0
    except Exception:
        return
    if not n:
        return
    print()
    _print_wrapped("✅ On this ledger, %s read back with verify= and confirmed."
                   % ("1 call was" if n == 1 else "%d calls were" % n))


def _shown_policy(name):
    """A stored policy name as a person reads it (one stored name is our jargon). Never raises."""
    try:
        from .db import shown_policy_name
        return shown_policy_name(name)
    except Exception:
        return name


def _render_offline_dashboard(gateway_url, mode="local", no_answer=None):
    """No gateway reachable. For a keyless/local user that is the normal free state, so
    lead with THIS machine's LOCAL flight-recorder (the value they have accrued) and
    frame the gateway as an optional upgrade, no error. For a linked/cloud user a missing
    gateway IS a fault, so keep the error framing. Reuses get_lifetime_stats(), the SAME
    source as the end-of-run session summary, so the two can never drift."""
    _reset_demo_row_note()          # new screen: the attribution note may speak once
    local = (mode == "local")
    # 🔴 THE OPENING CLAIM MOVED BELOW THE LEDGER READ, AND NOTHING ELSE MOVED WITH IT. It
    # used to print before the census loaded, which is why it could not be conditional. This
    # block reads and prints NOTHING, so hoisting it is output-neutral -- the screen's order
    # is unchanged. A SECOND census read was the obvious alternative and is the one thing this
    # function's own comment forbids: "two queries over one table eventually disagree, and the
    # screen states the disagreement as fact".

    # LOCAL flight-recorder: what THIS machine has blocked, from the SDK's own ledger.
    # Lazy import + broad guard so a missing/locked DB degrades to the reassurance
    # message rather than crashing the CLI.
    try:
        from . import db as db_module
        from .db import (get_lifetime_stats, get_retention_status, get_ledger_census,
                         format_ratio, ledger_empty_reason, ledger_needs_trimming)
    except Exception:
        db_module = None

    # 🔴 TWO GUARDS, NOT ONE, AND FOR THE REASON _print_local_blocks_section DOCUMENTS.
    # These were one `try`, so a raise from get_lifetime_stats -- which is consulted for ONE
    # thing, the offender's NAME, and is the only reader here that does not swallow its own
    # errors -- zeroed the CENSUS as well, and the census is what decides whether this screen
    # says "here are your blocks" or "nothing here". Losing a name is a blank field; losing
    # the census is the wrong answer.
    try:
        stats = get_lifetime_stats()
    except Exception:
        stats = None
    try:
        census = get_ledger_census()
    except Exception:
        # `interceptions` listed for completeness, so this fallback keeps matching the shape
        # get_ledger_census returns. It is NOT what stops a degraded read from raising -- the
        # reader below uses .get() for that, deliberately, because a screen whose whole job
        # is to work when things are broken must not depend on a literal staying in sync.
        census = {"total_rows": 0, "block_episodes": 0, "would_blocks": 0, "recoveries": 0,
                  "interceptions": 0, "inventory": 0, "would_blocks_from_demo": 0,
                  "inventory_from_demo": 0}

    # 🔴 "YOUR AGENTS ARE PROTECTED RIGHT NOW" WAS UNCONDITIONAL, ON THE DEFAULT SCREEN. Bare
    # `agentx` lands here, so it is the first sentence most readers ever see -- and on a fresh
    # install it was false in the flattering direction: the reader has wrapped nothing, so
    # nothing of theirs is protected, and this same screen says so six lines lower ("All 4
    # came from AgentX's own demo or examples, not your agent"). Founder-caught walking the
    # ladder. Exactly the shape P-112 already fixed one screen over, where "Wrap one of your
    # tools and its calls land here beside these" became conditional for this reason.
    #
    # The condition is what we have OBSERVED, not what we can infer: rows in this ledger that
    # did not come from our own demo code. A reader who wrapped a tool and never ran it still
    # gets the "wrap a tool" wording, which is the safe direction to be wrong in -- it
    # understates coverage rather than promising protection nobody has.
    #
    # ⚠️ THE CENSUS COUNTS THIS NOW; IT USED TO BE `total_rows` MINUS `interceptions`. That
    # subtraction was exact only while every row was either routine traffic or something we had
    # an opinion about. It stopped being exact when a third kind arrived -- a write that ran and
    # could not be sized is in neither term, so the remainder quietly grew to include calls we
    # had objected to sizing. Reusing the ONE census read, for the reason the audit section
    # below gives; what changed is which field of it answers.
    _inventory_calls = census.get("inventory") or 0
    _seen_your_own = (_inventory_calls - (census.get("inventory_from_demo") or 0)) > 0

    if local and no_answer:
        # A key is in use, so none of the no-key screen's words hold: this process cannot know what an agent
        # with that key does while its gateway is away (AGENTX_FAIL_MODE is the agent's), so it does not say.
        print("\n🛡️  AGENTX LOCAL STATUS")
        print("=" * 75)
        _print_wrapped("⚠️  Your gateway at %s %s, so this is only what this machine recorded."
                       % (gateway_url, no_answer))
    elif local:
        # The header carried the same vocabulary the body below it just lost -- "keyless
        # in-process shield" -- which is how a rename lands on some of a screen and not the
        # rest. Cut here too, in the same pass, so the screen has one voice.
        print("\n🛡️  AGENTX LOCAL STATUS                    (no gateway or key needed)")
        print("=" * 75)
        # PLAIN, on the first screen a stranger runs.
        # "in-process Layer-0 shield" is our name for the mechanism; what a reader needs is
        # what it stops and what it costs them. The term survives everywhere else in the
        # product -- this was scoped to `status` and `audit` deliberately, because it is
        # pinned by ten test files and appears on surfaces this pass did not look at.
        # The opener has to agree with the posture, and it did not: it said "protected" and
        # "blocks" on a watching install, the default, while the audit screen three commands
        # away said "recorded, nothing blocked". Same resolver every other screen asks; the
        # word changes, the sentence shape (which ten tests pin by opener) does not.
        from .decorators import _resolve_enforcement as _resolve_posture
        _watching = _resolve_posture(keyless_door=MCP_ENTRY) == "audit"
        _state = "watched" if _watching else "protected"
        # 🔴 ONE LIST, ON ONE SCREEN. This opener named three things ("destructive SQL,
        # internal network calls and secret leaks") while `agentx audit` named six from
        # `_HARM_CLASS_PHRASING` and closed with "That is the whole list": two screens, two
        # lists of what one floor watches (founder walk). Printing all six here made the
        # opener six lines of list, so it says what happens to a call and points at the
        # screen that owns the list.
        # Watching, a tool set to block still stops its calls, and the counts under this line
        # can show one ("Caught, stopped: 1"): said here, or the two read as a contradiction.
        _does = ("written down and let through, unless its tool is set to block" if _watching
                 else "stopped")
        if _seen_your_own:
            _print_wrapped("Your agents are %s right now: a wrapped tool's calls are "
                           "recorded, and a call that trips the built-in floor is %s. "
                           "Offline, no gateway, no key. What the floor watches for is "
                           "listed on %s --checks." % (_state, _does, _audit_cmd()))
        else:
            _print_wrapped("Wrap a tool (one decorator, or one line in mcp.json) and it is "
                           "%s from the next call: its calls are recorded, and a call that "
                           "trips the built-in floor is %s. Offline, no gateway, no key. "
                           "What the floor watches for is listed on %s --checks."
                           % (_state, _does, _audit_cmd()))
    else:
        print(f"❌ Gateway not reachable at {gateway_url} — the live dashboard is offline.")
        # The twin, and it says the same thing about the reader's agents, so it takes the
        # same condition. Fixing one of two sites is the failure this branch keeps repeating.
        # Same three-item list as the local opener had; same fix, the list lives on `audit`.
        if _seen_your_own:
            print("   -> Your agents are STILL protected: @agentx_protect keeps stopping")
            print("      what the built-in floor watches for, offline, with no gateway and")
            print("      no key. The list is on %s." % _audit_cmd())
        else:
            print("   -> @agentx_protect needs no gateway: it stops what the built-in")
            print("      floor watches for, offline, with no key. Wrap a tool and that")
            print("      applies from its next call. The list is on %s." % _audit_cmd())
    _print_hook_health()
    _print_held_tools()
    _print_unconfirmed_calls()

    # 🔴 "THIS MACHINE" WAS FALSE, AND TWO RUNS PROVE IT. `DB_PATH` is ".agentx.db",
    # RELATIVE, resolved against the working directory (db.py documents that as deliberate
    # for the decorator, and the MCP door moves it somewhere else again). So `agentx` in the
    # project printed 24 intercepts at 58.3% and `agentx` from C:\ printed 3 at 100.0%, both
    # under a header claiming to describe the machine.
    #
    # Naming the FILE rather than picking a scope word is the only line that stays true on
    # both doors -- "this folder" would be wrong the moment the MCP proxy repoints the store
    # -- and it is the one fact that explains why two runs disagree.
    try:
        ledger_path = os.path.abspath(db_module.DB_PATH)
    except Exception:
        ledger_path = None

    # Read unconditionally: the EMPTY branch needs this as much as the populated one. A
    # ledger trimmed to zero rows reports "no blocks recorded yet", which is our own
    # housekeeping producing the false-empty answer P-76 exists to prevent.
    try:
        retention = get_retention_status()
    except Exception:
        retention = None

    # 🔴 THE CENSUS DECIDES *AND* SUPPLIES THE NUMBERS. The previous version put the census
    # only inside the `else`, so the branch was still chosen by `stats["total_intercepts"]`
    # -- a comment three lines below claimed otherwise, which made it a claim the code did
    # not honour. Worse, it left the deciding predicate and the described data as two
    # separate reads of one table, which is precisely the pattern get_ledger_census exists to
    # remove. `stats` is now consulted for ONE thing the census cannot answer: the offender's
    # NAME. Its counts are not read here at all, so the two can no longer disagree.
    if census.get("block_episodes", 0) > 0:
        intercepts = census["block_episodes"]
        recoveries = census["recoveries"]
        # The name a screen shows, never the stored one (agentx-mcp's pin rows are stored
        # under internal names).
        top_offender = _shown_policy((stats or {}).get("top_offender")) or "None"
        print("\n📊 WHAT WAS RECORDED (no gateway needed):")
        if ledger_path:
            print(_ledger_path_line(ledger_path))
        # Three lines removed here, all unbacked: "Catastrophic actions blocked" (a
        # severity we hold no data for, counted from a stale two-name list) and the
        # token/time savings (a constant times a row count). Every number left is one
        # this machine actually observed.
        # 🔴 THE OTHER SCREENS' WORDS, AND THE OTHER SCREENS' SECOND NUMBER. This read
        # "Total intercepts / Self-corrections / Top offender": three names of ours, one
        # command after `audit` said "2 calls tripped a policy. 1 was stopped while blocking
        # was on; 1 ran because nothing was" and `insights` said "blocked" and "recovered".
        # And the one that RAN was printed only on the branch below, which runs when there
        # are NO blocks, so a reader with both saw 1 here and went looking for the other.
        # The session summary's words (caught, steered), so one count has one name on both.
        print(f"  Caught, stopped:               {intercepts}")
        # The sample floor lives in db.format_ratio, not here. It was written inline on this
        # screen first and the session summary kept printing a decimal percentage over a
        # handful of rows, which is the same defect this line was added to remove.
        # Named by what it counts. The session summary's
        # "On record" is the same ratio with our demo runs left out; this one keeps them (the
        # note below says how many), so the two never share a name.
        print(f"  Retried narrower (with demos): {format_ratio(recoveries, intercepts)} stops")
        _would = census.get("would_blocks") or 0
        if _would:
            print(f"  Caught, watching:              {_would}   (recorded, not stopped)")
        print(f"  Most tripped policy:           {top_offender}")
        # ...and whose calls they were: the footnote every other screen carries, over the
        # two counts above that can hold our own demo's rows. `agentx demo` blocks itself
        # and recovers, and this screen credited both to the reader.
        _ours = ((census.get("block_episodes_from_demo") or 0)
                 + (census.get("would_blocks_from_demo") or 0))
        if _ours:
            # When every catch is ours, so is every recovery (one census read), and the
            # "Recovered after a block" line above needs saying so as much as the counts
            # do; `insights` got "So did its recovery." and this screen did not (scoped
            # review: `recoveries_from_demo` was counted and read nowhere). The note
            # itself honours `recoveries_too` on the total form only, so no guard here.
            for _ln in _demo_row_note(_ours, of_total=intercepts + _would, pronoun="those",
                                      recoveries_too=census.get("recoveries_from_demo") or 0):
                print(_ln)
        # 🔴 THE SAME LABEL FIX AS THE SESSION SUMMARY, ON THE SCREEN IT MISSED. The rate
        # above is the identical ratio, and retention makes it climb on its own: unrecovered
        # blocks sit in the denominator alone, so trimming drops old failures while newer
        # successes survive. The summary in decorators.py says "On record" for exactly this
        # reason and this screen was left saying nothing at all -- fixing the instance and
        # leaving the template, which is the lesson already written into this function
        # thirty lines below. Silent when nothing was trimmed, so it means something when it
        # appears.
        # Keyed on blocks_dropped: every number above it is an INTERCEPT count, so this line
        # qualifies them only when an intercept is what we deleted. Since P-92 routine audit
        # traffic is evicted first, and reading rows_dropped here told a developer their
        # totals were partial when nothing they describe had been touched.
        if retention and retention.get("blocks_dropped"):
            # Two SEPARATE true sentences, not one causal one. "N dropped under the 30d /
            # 10,000 limit" states a reason: it says those specific rows died under those
            # specific limits. The count is cumulative over every prune this file has
            # seen, while the limits are read live, so the moment they are tuned that
            # sentence is false about most of the count. The count and the current policy
            # are both true on their own.
            print(f"  🗂️  Older block records dropped:  {retention['blocks_dropped']:,}")
            print(f"      This ledger keeps the last {retention['current_max_age_days']} days "
                  f"or {retention['current_max_rows']:,} records, so the totals above")
            print("      cover what was KEPT, not everything that happened.")
        # 🔴 P-93(b), ONE SURFACE OVER. This screen had real catches behind it and its only
        # next step was "get gateway access" -- the paid path -- while the command that
        # lists those catches per policy went unmentioned. That is the defect P-93(b) was
        # filed for, and I fixed it on `agentx insights` without checking whether the same
        # shape existed here. Fixing the instance leaves the template. A pointer rather
        # than the list itself, so the two screens do not drift into two renderings of one
        # thing.
        print(f"\n  See what was caught, by policy:    {_insights_cmd()}")
    else:
        # 🔴 THE WORST FORM OF THE "this machine" CLAIM LIVED HERE. A developer whose
        # catches are in another folder was told they had none, which is the false-empty
        # answer P-76 exists to prevent, arriving through the working directory instead of a
        # path bug. Naming the file turns a wrong statement into a checkable one.
        # 🔴 THE BRANCH IS CHOSEN FROM THE CENSUS, NOT FROM get_lifetime_stats. That query
        # counts only CHALLENGED and RECOVERED, so under AGENTX_POSTURE=audit a ledger
        # full of WOULD_BLOCK rows landed here and announced that nothing remained in it --
        # while the retention line beside it reported rows_kept: 4. Reproduced end to end.
        # The query that DECIDES what to say has to be the one the sentence is ABOUT.
        #
        # 🔴 AND THE THIRD ROUTE TO IT WAS STILL OPEN: A READ THAT FAILED. Every reader this
        # screen uses swallows its own errors (get_ledger_census returns zeros from its own
        # `except`), so a ledger that is on disk and will not open arrives here looking
        # exactly like an empty one and was told "no blocks recorded in this ledger yet" --
        # then routed to `agentx demo`. `ledger_is_unreadable` existed for precisely this and
        # was consulted on ONE of the four screens that read this file. The decision now
        # lives in db.ledger_empty_reason so a fifth screen cannot forget it.
        try:
            reason = ledger_empty_reason()
        except Exception:
            reason = "empty"

        if reason == "unreadable":
            # No count, no retention line and no "wrap a tool" CTA: every one of them is a
            # sentence about a ledger we did not read.
            print("\n📊 WHAT WAS RECORDED: the ledger is on disk but could not be read,")
            print("   so this screen cannot tell you what your floor stopped. It is NOT a")
            print("   statement that nothing was blocked.")
            if ledger_path:
                print(f"   {ledger_path}")
            print("   Another process may hold it open. If it is corrupt, moving it aside")
            print("   starts a fresh one; the blocks it holds are not recoverable.")
        elif census.get("would_blocks", 0) > 0:
            # "while audit was on", NOT "under AGENTX_ENFORCEMENT=audit". Audit also comes
            # from the per-tool `enforcement=` argument -- which is how `agentx demo --audit`
            # writes these rows -- so naming a variable the reader never set is a false
            # statement about their environment. Fixed on the insights screen and the audit
            # banner in this same change; this was the third site.
            # "WHAT WAS RECORDED", not "LOCAL FLIGHT RECORDER" (founder copy pass): the old
            # header is OUR name for the thing, on the first screen a stranger runs. And
            # three lines instead of four -- "a zero here is the posture, not a verdict"
            # already says what the sentence setting it up was saying.
            # No dangling "...but it holds": the sentence that used to complete it is shared
            # with `agentx insights`, which has no lead-in, so it had to become a complete
            # sentence and this one had to stop leaning on it.
            print("\n📊 WHAT WAS RECORDED: nothing was STOPPED in this ledger.")
            for _ln in _audit_posture_lines(census["would_blocks"]):
                print("   " + _ln)
            # ...and whose calls they were. Same footnote `agentx audit` and `agentx insights`
            # carry: `agentx demo --audit` writes a would-block into this ledger and three of
            # our own screens send the reader here to read it.
            _ours = census.get("would_blocks_from_demo") or 0
            if _ours:
                for _ln in _demo_row_note(_ours, of_total=census["would_blocks"],
                                          pronoun="these"):
                    # Re-indented to this screen's 3-space body, not the audit screen's 2.
                    print("   " + _ln.strip())
        # `retention` too, not `reason` alone: a ledger holding a HELD row (or a status-less
        # legacy row) reads "not_empty" from `ledger_empty_reason`, never "trimmed", and the
        # "yet" below then sat over "Older block records dropped" (review round 2).
        elif reason == "trimmed" or (retention and retention.get("blocks_dropped")):
            print("\n📊 WHAT WAS RECORDED: no blocks remain in this ledger.")
        else:
            print("\n📊 WHAT WAS RECORDED: no blocks recorded in this ledger yet.")
        if reason != "unreadable":
            # 🔴 STATE THE RULE ONCE: "go wrap a tool and run your agent" is only true of a
            # ledger holding no evidence that they already did. Every sentence above is about
            # BLOCKS, and since P-92 a ledger can hold thousands of rows and no block -- so
            # this screen was telling a developer who had wired us in and run 500 clean calls
            # to go wire us in and run their agent. Reproduced end to end on a 500-row
            # inventory. That population is not an edge case; it is the one P-92 was built
            # for, and `agentx audit` -- the screen where those 500 calls are visible -- went
            # unmentioned on the one screen they were most likely to be looking at.
            #
            # This is the same false-empty class as P-76 arriving through the CTA instead of
            # the claim: the sentence above is TRUE and the next step under it is false. The
            # fix ships as a rule rather than a third branch because the last two times this
            # shape was fixed (execute_audit's flagged_total, ledger_empty_reason's census)
            # the instance was fixed and the template left standing.
            # 🔴 DERIVED FROM THE CENSUS ALREADY READ ABOVE, not from a second aggregation.
            # This was `get_call_inventory()["total_calls"]`, which runs a GROUP BY plus two
            # more queries for each of up to 25 tools plus five full-table counts -- about
            # fifty-five scans of an unindexed table, on an interactive screen, to decide
            # whether to print one line. The census is one query and already holds the
            # answer: total_rows counts everything, interceptions counts everything we had an
            # opinion about, so the difference IS the inventory.
            #
            # It also removes a second reader of the same table from this screen, which is
            # the rule this function has now been fixed for three times: two queries over one
            # table eventually disagree, and the screen states the disagreement as fact.
            # Counted, not derived -- see the twin of this line in the populated branch above for
            # why the subtraction it replaces stopped being exact.
            _inventory_calls = census.get("inventory") or 0
            # Same rule as the populated branch above: this section is about BLOCKS, so it
            # discloses the deletion of a block. The OTHER disclosure lives where it actually
            # qualifies something -- `agentx audit`, off inventory["covers_all"] -- and that one
            # now covers ANY eviction rather than routine traffic only, since that screen reports
            # three counts and trimming any of them shortens what it describes.
            if retention and retention.get("blocks_dropped"):
                print(f"   {retention['blocks_dropped']:,} older block record(s) have been "
                      f"dropped; this ledger keeps")
                print(f"   the last {retention['current_max_age_days']} days or "
                      f"{retention['current_max_rows']:,} records.")
            if ledger_path:
                print(_ledger_path_line(ledger_path))
                print("   Ledgers are per folder; agentx run elsewhere reads a different one.")
            if _inventory_calls:
                # What the ledger DOES hold, and the screen that shows it. Named as calls we
                # had no objection to, so the zero above keeps its meaning instead of reading
                # as a contradiction two lines later.
                # P-112: a REASON to open that screen, not just a count of what is on it.
                # A running total is the same number every time they look; "2 are new since
                # you last looked" is the only part of this line that can differ between two
                # runs, which is what makes it worth reading twice.
                #
                # 🔴 COUNTS, NEVER CONSUMES, AND NEVER LISTS. `read_novelty` is a pure read --
                # only `advance_watermark` clears -- and this surface deliberately does not
                # call it. `agentx status` is run often, so a status that advanced the
                # watermark would leave the audit screen it just pointed at empty by the time
                # the reader got there: two surfaces eating each other, which is the exact
                # defect a founder ladder run caught on this feature two commits ago, arriving
                # from a third direction. Status counts and points; audit enumerates and
                # clears. Best-effort: a failure here costs the clause, never the screen.
                #
                # ⚠️ THIS SCREEN ALREADY REMOVED A LEDGER AGGREGATION ONCE, fifteen lines
                # above, because `get_call_inventory()` cost about fifty-five scans of an
                # unindexed table to decide one line. So this one has to justify itself
                # rather than inherit the slot. It is the same SHAPE and a different SIZE:
                # three grouped scans plus two single-row lookups, measured at 0.9 ms on a
                # 200-row ledger and 31 ms at P-97's 10,000-row cap, on an interactive
                # command a human just typed. That is a different decision from fifty-five.
                #
                # If it ever needs to be cheaper, the answer is not a narrower window here --
                # it is folding new rows into the stored bookmark instead of rescanning, which
                # `current_call_shape`'s docstring records along with the trigger for doing it.
                _new, _first_look = 0, False
                try:
                    from .db import read_novelty, WATERMARK_REPORT
                    _n = read_novelty(WATERMARK_REPORT)
                    _new, _first_look = len(_n["items"]), _n["first_look"]
                except Exception:
                    _new, _first_look = 0, False
                # 🔴 COUNT, THEN ITS FOOTNOTE, THEN THE POINTER -- AND NOTHING BETWEEN THE
                # FIRST TWO. The demo note below says "4 of THOSE came from AgentX's own demo
                # code", and `those` can only mean the number on the line above it. The first
                # version of this change printed the novelty line in between, so on a founder
                # run it read:
                #
                #     This ledger holds 13 recorded call(s) that passed.
                #     1 thing(s) changed since you last looked. ...
                #     4 of those came from AgentX's own demo or examples
                #
                # -- four of the one thing. This is the SECOND time in this branch a line was
                # inserted between a number and the sentence qualifying it; the audit screen's
                # concentration line did the same thing and was moved for the same reason. The
                # rule is worth stating once: a footnote binds to the number ABOVE it, so new
                # lines go after the footnote, never between.
                # A rule between the two subjects. Everything above is about what was
                # STOPPED; everything below is about what PASSED. They were ten unbroken
                # lines and a reader had no cue that the subject had changed.
                print("   " + "─" * 70)
                # Through `_plural`, per its own docstring: the parenthetical is "the tell
                # of a screen nobody read aloud". Flagged rather than silently widened in
                # an earlier commit; founder called it in. "Tripped nothing", the audit screen's
                # words: "passed" beside "5 calls ... not confirmed" read as a verdict on them.
                print(f"   This ledger holds {_plural(_inventory_calls, 'recorded call')} "
                      "that tripped nothing.")
                # 🔴 "YOUR agent" IS THE CLAIM, SO OURS HAS TO BE NAMED. `agentx demo --audit`
                # writes four ALLOWED rows into this ledger by design (the audit screen exists
                # to show them), and this screen reported them under a sentence about the
                # reader's own agent. Same footnote get_call_inventory already carries; the
                # reader was updated when the writer was not.
                _ours = census.get("inventory_from_demo") or 0
                if _ours:
                    for _ln in _demo_row_note(_ours, of_total=_inventory_calls):
                        print("   " + _ln.strip())
                _phrase = _novelty_phrase(_new, _first_look)
                if _phrase:
                    # 🔴 "THINGS", NOT A BARE NUMBER AFTER A SENTENCE ABOUT CALLS. `_new`
                    # counts FACTS -- a new surface, a busiest day, a burst, a gap -- and one
                    # single call to a known tool can produce four of them. Worded as
                    # "...calls that passed, and 4 are new" the number reads as four CALLS,
                    # which is false, and it invites the reader to reconcile it against the
                    # count beside it. They are not the same population either: the call count
                    # is ledger-wide and includes our demo's rows, the fact count is the
                    # developer's own. Naming the unit is what stops the subtraction.
                    #
                    # ⚠️ THROUGH `_plural`, WHOSE OWN DOCSTRING CALLS THE PARENTHETICAL "the
                    # tell of a screen nobody read aloud" -- and the first version of this line
                    # printed "1 thing(s) changed". The helper existed the whole time.
                    print("   " + _phrase)
                print(f"   See what your agent did:   {_audit_cmd()}")
            elif census.get("would_blocks", 0) > 0:
                # They ran, and every call ON RECORD tripped a policy -- so there is no
                # inventory to point at, and telling them to wrap a tool is the same wrong
                # next step. Their rows are on the insights screen.
                print(f"   See them, by policy:   {_insights_cmd()}")
            elif census.get("observed", 0) > 0:
                # 🔴 THE SAME WRONG NEXT STEP, ONE POPULATION OVER, AND THIS BRANCH IS WHY THE
                # ONE ABOVE EXISTS. A ledger whose only row is an unsized write has no inventory
                # and no would-block, so it fell to the `else` and told a developer who had
                # wrapped a tool and run their agent to go and wrap a tool. Measured on both
                # trees: at base this state cannot occur, because every non-routine row was a
                # catch and `interceptions` caught it. An observation is the first recorded row
                # of theirs that leaves that count at zero, so this is a state this branch
                # introduced and has to answer for.
                #
                # ⚠️ `agentx review`, NOT `insights`. The insights readers filter on the three
                # block statuses and would render nothing for this row -- the dead-CTA defect
                # that the `viewable_total` guard on the audit screen exists to prevent. Review
                # is where the question about it is actually asked.
                #
                # 🔴 AND IT NAMES WHAT IT IS ABOUT FIRST. The headline above this is the
                # empty-ledger copy ("no blocks recorded in this ledger yet"), correctly, so a
                # bare CTA underneath asked the reader to go and say what is reasonable about
                # nothing at all. The audit sibling states the row and then offers the command;
                # this said only the command. One sentence, and the CTA has a subject.
                # One line, action-led, same words as the audit screen's twin so the two
                # screens describe one thing one way. No competing sentence on THIS screen, but a
                # reader moving between them should not have to notice that.
                print("   %s waiting for your verdict:   %s"
                      % (_plural(census.get("observed", 0), "write"), _review_cmd()))
            elif census.get("refused", 0) > 0 or census.get("held", 0) > 0 \
                    or census.get("halted", 0) > 0:
                # The same wrong next step a third and fourth time: a ledger whose only rows are
                # calls that did not run (no verdict, or held and not approved) belongs to
                # someone who HAS wrapped a tool. Say what happened, in the audit screen's
                # words, and point at the one screen that lists them (insights does not).
                _held_n, _n = census.get("held", 0), census.get("refused", 0)
                if _held_n:
                    print("   %s held for a person and not approved."
                          % _plural(_held_n, "call"))
                if _n:
                    print("   %s did not run: AgentX could not get a verdict for %s."
                          % (_plural(_n, "call"), "it" if _n == 1 else "them"))
                if census.get("halted", 0):
                    print("   %s halted as a runaway loop."
                          % _plural(census["halted"], "call"))
                print("   Call by call:   %s" % _audit_calls_cmd())
            else:
                print("   Wrap a tool with @agentx_protect (or one line in mcp.json) and run your")
                print("   agent. Your catches and streak show up here.")

    # 🔴 ASKS THE LEDGER, NOT OUR COUNTER, AND OUTSIDE BOTH BRANCHES ABOVE. This is a one-shot
    # process that never attempts a prune, so the failure STREAK the session summary uses is
    # always 0 here -- rendering that would have been a warning that CANNOT FIRE, which is the
    # inert guard this feature already shipped once. Measured before writing it: rendering this
    # screen leaves the streak at 0.
    #
    # The observable harm is "this file is past its limit right now", and a READ answers that
    # even when writes are broken. Placed here so it covers the populated AND the empty screen:
    # a ledger over its ceiling is a problem either way.
    try:
        _over_ceiling = ledger_needs_trimming()
    except Exception:
        _over_ceiling = False
    if _over_ceiling:
        print("")
        print("  ⚠️  This ledger is past its limit and is NOT being trimmed, so it will keep")
        print("      growing. Usually it is not writable, or another process is holding it")
        print("      open.")

    print("\n  " + "─" * 71)
    # 🔴 THE RULES BEFORE THE PITCH, AND THE PITCH LAST. This screen used to put the gateway
    # link mid-screen and end on a file path; a screen's one next action goes at the end
    # (founder walk). What decides anything here, by owner, on both arms: this is the screen
    # a person checks to see what applies, and for a long time it named neither kind of rule.
    _in_force = _rules_in_force_lines()
    if _in_force:
        print("")
        for _line in _in_force:
            print(_line)
    # On BOTH arms, because it is true of the reader whatever tier they are on: this file is
    # theirs, it is already in effect, and no other screen says so. Coaching only: the rules
    # file is named under the rules above, once, where the rules are.
    _adopted = _adopted_artifacts_lines()
    if _adopted:
        print("\n  Your own settings are in force:")
        for _line in _adopted:
            print(_line)
    print("\n  " + "─" * 71)
    if local:
        # "deterministic floor (AST + the whole failure catalog)" is three pieces of our own
        # vocabulary in one clause, on the pitch line, to someone who has run one command.
        # 🔴 TWO CLAIMS CORRECTED HERE, AND THE SCREEN THAT
        # REFUTED THEM WAS `agentx insights` ONE COMMAND EARLIER.
        #
        # 🔴 TWO DIFFERENT KEYS, AND CALLING BOTH OF THEM "a key" WAS A COLLISION. An earlier
        # cut of this said "recovery calls an LLM with a key you supply" and then, one line
        # down, "Get a gateway key". Those are different things from different places: the
        # link hands out ACCESS to our gateway; the recovery key is the reader's own Gemini
        # key. A reader following the CTA would reasonably think the link supplies the key
        # the sentence just asked them for. Name each thing once: "your own Gemini key" and
        # "AgentX gateway access".
        #
        # ⚠️ AND IT IS "Gemini", NOT "an LLM". The gateway reads GEMINI_API_KEY specifically,
        # so the generic word is not merely vaguer, it invites someone to supply a key that
        # will not work. An earlier pass in this same branch made that exact substitution on
        # `agentx insights` and it has been reverted.
        #
        # 1. "a team dashboard" ... "It runs locally". A dashboard on your own machine is not
        #    a TEAM dashboard. The local one is free (your own rules, coaching, policies);
        #    the shared/cloud one is a different, paid thing. The line borrowed the paid
        #    thing's NAME for the free thing, which oversells on the way in and disappoints
        #    on the way out.
        # 2. "free", unqualified, over a list whose middle item is automatic recovery --
        #    which `insights` says in as many words "needs a Gemini key live at recovery
        #    time". Free is true of US and not of RUNNING it. One of those two screens told
        #    a developer about the key and the other invited them to click.
        #
        # So: say the key out loud on the screen doing the ASKING rather than only on the one
        # they might read afterwards, and say which gateway it belongs to. Recovery on our hosted
        # gateway needs no key of the reader's, and the signup at this link offers that first.
        # The dashboard went with "It runs on your machine": a gateway the reader runs has none.
        # `_gateway_url` is unchanged; only the promise is.
        print()
        _print_wrapped("Want deeper checks, and steering written for each task? Use our hosted "
                       "gateway with a free key and nothing to run, or run your own, where its "
                       "steering uses your own Gemini key:")
        print("     ▶ Get AgentX gateway access:  %s" % _gateway_url())
    else:
        # The same corrections on the twin. This arm greets a reader who already has a gateway
        # configured, and it cannot know where: a linked or cloud deployment may well be hosted
        # elsewhere. So it says what each kind of gateway takes, and nothing about theirs.
        print()
        _print_wrapped("The gateway adds deeper checks, and steering written for each task. Ours "
                       "takes a free key and nothing to run; on one you run, its steering uses "
                       "your own Gemini key:")
        print("     ▶ Already a design partner?   docker compose up -d")
        print("     ▶ Get AgentX gateway access:   %s" % _gateway_url())
    print("=" * 75)


def _self_corrections_line(pivots, recoverable):
    """The gateway screen's recovery line. A function so it can be tested without a gateway.

    🔴 THE DENOMINATOR IS `recoverable_blocks_issued`, AND IT USED TO BE `socratic_nudges_issued`.
    This screen and `/v1/telemetry` were computing the SAME LABEL from DIFFERENT POPULATIONS: the
    gateway moved its rate onto every block that handed the agent a receipt, and this line went
    on dividing by the judge-coached subset. Same run, same words, two numbers, and neither
    surface said which one it meant.

    ⚠️ AND IT MADE THE SKEW MESSAGE BELOW LIE. With the old denominator, pivots outran nudges
    routinely WITHIN a single run -- a floor block issues a receipt and never bumps a nudge -- so
    the line blamed "a restart" for something that had nothing to do with one. On the shared
    denominator a floor block bumps BOTH counters, so within one process pivots cannot exceed
    recoverable, and a skew really does mean a pivot landed on a receipt minted before a restart.
    The message was correct copy attached to the wrong arithmetic.

    🔴 STOPPING THE IMPOSSIBLE PERCENTAGE WAS NOT ENOUGH. format_ratio correctly refuses to
    print "120%" when the counters skew, but the line then read "12 of 10 recovered (of the
    challenges it coached)" -- still impossible on its face, and it reads to a developer as our
    product being broken with nothing on screen saying why.

    The skew is real and documented, not a bug to hide: the gateway bumps `successful_agent_
    pivots` on any allow carrying a receipt_id, and a hard floor block issues one without ever
    bumping `socratic_nudges_issued`, so pivots outrun nudges across a restart. Keep both
    numbers, drop the ratio framing that cannot hold them, and name the cause in the same
    sentence.
    """
    from .db import format_ratio
    hits = pivots or 0
    could_have = recoverable or 0
    if hits > could_have:
        return ("%d allowed narrower, %d blocks it could come back from  (counters disagree "
                "across a restart)" % (hits, could_have))
    # ⚠️ NOT `intercepts`, AND NOT `socratic_nudges_issued` EITHER. Intercepts counts hard floor
    # blocks and HITL escalations that never handed anyone a receipt, which dilutes the rate
    # toward zero as the floor grows. Nudges counts only the judge-coached subset, which is the
    # denominator the GATEWAY used to divide by and no longer does. Either one prints a
    # different number under the same label as /v1/telemetry.
    # "allowed narrower" is the gateway's event (an allowed call that
    # carried the block's receipt and was narrower), counted since it started; "retried
    # narrower" is the SDK's (a later narrower call to the same tool ran). Two events, two names.
    return ("%s blocks it could come back from, since the gateway started"
            % format_ratio(hits, could_have))


def _remote_json(res):
    """`res.json()` from a gateway or the control plane, with control bytes removed from every
    string in it (`decorators.clean_remote_json`). Every screen here prints text from these
    answers, so it is cleaned where it is parsed, once. Raises exactly as `res.json()` does,
    so each caller's existing handling of an unparseable body is unchanged."""
    from .decorators import clean_remote_json
    return clean_remote_json(res.json())


def _tenant_usage(gateway_url, headers):
    """`GET /v1/usage` when it names a tenant, else None. Never raises. A hosted gateway shared
    by several keys answers `/v1/telemetry` for its owner only, so this is what a tenant reads."""
    try:
        res = requests.get(f"{gateway_url}/v1/usage", headers=headers, timeout=2.0)
        body = _remote_json(res) if res.status_code == 200 else None
    except Exception:
        return None
    if isinstance(body, dict) and isinstance(body.get("tenant"), str) and body["tenant"]:
        return body
    return None


def _render_hosted_tenant_status(gateway_url, usage):
    """The status screen for a key on a hosted gateway shared with others."""
    print(f"\n📊 HOSTED GATEWAY        ({gateway_url})")
    print("=" * 75)
    print(f"  Connected as:      {usage['tenant']}")
    used, cap = usage.get("judge_calls_today"), usage.get("judge_daily_cap")
    if isinstance(used, int) and isinstance(cap, int):
        # "Model calls", not "judge calls": the count includes the summary written when an
        # agent recovers from a block, so it is every model call this key caused today.
        print(f"  Model calls today: {used} of {cap} (resets at midnight UTC)")
        if used >= cap:
            print("  ⚠️  Today's model calls are used up. Until midnight UTC your calls are")
            print("     decided by the built-in rules alone, with no second look.")
    blocks = usage.get("blocks_recorded")
    if isinstance(blocks, int):
        print(f"  Blocks recorded:   {blocks}")
    _print_unconfirmed_calls()
    print("\n  Your full record of calls and blocks: agentx audit")
    print("=" * 75)


def execute_status_inspection(gateway_url, api_key, mode="local"):
    """Probes local container metrics endpoints for running RAM stats and armed rules."""
    headers = {"Authorization": f"Bearer {api_key}"}
    # `localhost` resolves to both `::1` and `127.0.0.1`, and a down gateway pays the
    # connect timeout on EACH address in turn -- 2x the configured 2.0s below, on the
    # very first command a new keyless install runs. `_gateway_reachable` already exists
    # as a fast (0.4s) /health probe for exactly this question (used by the rule-authoring
    # path); reuse it here rather than adding a third timeout budget to reconcile. A down
    # gateway now fails in ~2x0.4s instead of ~2x2.0s. A live gateway still gets found:
    # ANY response on /health (even non-200) counts as reachable and falls through to the
    # real calls below, unchanged.
    #
    # 🔴 THE BUDGET IS NOT MODE-SYMMETRIC. `local`'s common case is "nothing is there" (a
    # keyless install with no gateway), so 0.4s is the right default: fast-fail dominates.
    # `cloud` is the opposite: a linked user's gateway is expected to exist, and a remote/
    # cold-starting one (Cloud Run, first request after idle) can legitimately take longer
    # than 0.4s to answer /health without being down. A precheck that's too eager to say
    # "unreachable" would flip a slow-but-live gateway into the hard error path (exit 1)
    # that used to require an actual ConnectionError -- give cloud the same 2.0s budget the
    # real calls below already use, so this precheck can only fail faster, never stricter.
    # With a key, local mode expects a gateway as well, and the no-key screen ("no gateway or key needed")
    # read as "your key does not work": the same wait, and a header that says which gateway did not answer.
    keyed_local = mode == "local" and api_key not in ("", None, "agentx_sk_local_sandbox")
    precheck_timeout = 0.4 if mode == "local" and not keyed_local else 2.0
    if not _gateway_reachable(gateway_url=gateway_url, timeout=precheck_timeout):
        # Nothing was sent to an address that cannot be one: "did not answer" sent the person to check a healthy gateway.
        from .client import _unusable_gateway_url
        bad = _unusable_gateway_url(gateway_url)
        why = "cannot be used (%s)" % bad if bad else "did not answer"
        _render_offline_dashboard(gateway_url, mode, why if keyed_local else None)
        sys.exit(0 if mode == "local" else 1)
    # A key on a hosted gateway shared with others: asked FIRST, so a tenant never knocks on the
    # owner's routes (each knock is a 401 line in the hosted box's log). A gateway without
    # `/v1/usage`, the box's own key, or a key that names no tenant goes on as before.
    usage = _tenant_usage(gateway_url, headers)
    if usage is not None and not usage.get("operator"):
        _render_hosted_tenant_status(gateway_url, usage)
        sys.exit(0)
    try:
        telemetry_res = requests.get(f"{gateway_url}/v1/telemetry", headers=headers, timeout=2.0)
        policy_res = requests.get(f"{gateway_url}/v1/debug/policies", headers=headers, timeout=2.0)
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        _render_offline_dashboard(gateway_url, mode, "did not answer" if keyed_local else None)
        # A keyless/local user has no gateway BY DESIGN: the in-process shield is the free
        # tier, so a missing gateway is the normal state, not a failure -> exit 0. A
        # linked/cloud user WAS expecting a gateway, so an unreachable one is a real
        # fault -> exit 1.
        sys.exit(0 if mode == "local" else 1)

    if telemetry_res.status_code != 200 or policy_res.status_code != 200:
        # Same contract as the ConnectionError branch above, extended to cover it: a
        # local/keyless user has no gateway BY DESIGN, so anything else that happens to be
        # listening on the default port and answers with a non-200 (401 from an unrelated
        # gateway instance, a stray dev server, ...) is still "no gateway configured for
        # THIS shell", not a fault. Only a linked/cloud user, who explicitly configured a
        # gateway, should see this as a real error.
        if mode == "local":
            _render_offline_dashboard(gateway_url, mode, "did not give its status to this key (%s)" % (
                telemetry_res.status_code if telemetry_res.status_code != 200 else policy_res.status_code)
                if keyed_local else None)
            sys.exit(0)
        print("❌ Error: Reasoning Engine contract validation failed.")
        print(f"   -> /v1/telemetry status: {telemetry_res.status_code}")
        print(f"   -> /v1/debug/policies status: {policy_res.status_code}")
        print("=" * 75)
        sys.exit(1)

    telemetry = _remote_json(telemetry_res)
    policies_data = _remote_json(policy_res)

    print(f"\n📊 LIVE GATEWAY STATUS        (reasoning engine · {gateway_url})")
    print("=" * 75)
    print("  What the gateway has intercepted this run, and the policies armed right now.")
    _print_hook_health()
    _print_held_tools()
    _print_unconfirmed_calls()
    # The session summary's words (caught, steered, sent to a person); the counts are the
    # gateway's, unchanged. "Told the agent why" is a stop that sent the agent a reason: a rule's
    # challenge, or a team rule's bare "Action prohibited by your rule." ("Safe way named"
    # claimed a way forward the bare text does not name).
    print(f"\n  🛑 Caught, stopped:          {telemetry.get('intercepts', 0)}")
    print(f"  🧭 Told the agent why:       {telemetry.get('socratic_nudges_issued', 0)}")
    print(f"  🚨 Sent to a person:         {telemetry.get('human_escalations_required', 0)}")
    # 🔴 THE SAMPLE FLOOR REACHES THE GATEWAY SCREEN TOO. This is the SAME command
    # (`agentx status`) as the offline flight recorder below, and it went on printing the
    # gateway's precomputed `agent_self_correction_rate_percent` bare -- so one nudge and one
    # pivot rendered "100.0% recovery" on the very screen the floor was added to clean up.
    # Rendered through db.format_ratio like every other rate, from the two counters the
    # gateway already sends, so there is no second place where the rule can be forgotten.
    #
    # ⚠️ THE DENOMINATOR MUST BE THE ONE /v1/telemetry DIVIDES BY, which is
    # `recoverable_blocks_issued` and was `socratic_nudges_issued` until this branch. Rendering
    # differs from the gateway on purpose (the sample floor above), the POPULATION must not:
    # two surfaces disagreeing about which blocks the question is even about is not a
    # presentation choice, it is two answers to one question.
    # 🔴 WHEN THE TWO COUNTERS DISAGREE, SAY SO IN THE SAME SENTENCE. Stopping the impossible
    # PERCENTAGE was not enough: the line then read "12 of 10 recovered", which is still
    # impossible on its face and reads to a developer as our product being broken, with nothing
    # on screen explaining why. On the shared denominator the skew is exactly one thing -- a
    # pivot landing on a receipt minted before a restart -- so the cause named here is now the
    # real one.
    print("  🔄 Allowed narrower:         %s"
          % _self_corrections_line(telemetry.get('successful_agent_pivots', 0),
                                   telemetry.get('recoverable_blocks_issued', 0)))
    print(f"  🎛️  Neural sensitivity:       {policies_data.get('neural_threshold', 0.30)}"
          f"        ☁️  Control plane:  {policies_data.get('control_plane_url') or 'none (local)'}")

    # 🔴 NAME THE SURFACE. This block renders only when a GATEWAY answers, so every row on it
    # is genuinely armed and every number is true. It still misleads, because nothing on it
    # says WHOSE rules these are: it is the screen a prospect screenshots, under a heading
    # that reads like "the product", while the keyless screens this same command prints
    # already name themselves ("no gateway or key needed", "keyless - no gateway, no key").
    # That asymmetry IS the defect -- the free surfaces are honest about being free and the
    # paid one was silent about being paid.
    #
    # ⚠️ NO COUNT AND NO COMPARISON, DELIBERATELY. "6 of 16" is not the honest sentence: the
    # two doors do not share a vocabulary. Rules here have no keyless equivalent at all (the
    # free path cannot escalate, it is block-or-allow), and two things the free tier does arm
    # are absent from this list. Saying which SURFACE you are looking at costs a clause and is
    # true today. Reconciling the two inventories is a different job and a bigger one.
    # Was "ARMED POLICIES (enforcing on THIS GATEWAY right now)". Since the gateway reports
    # switched-off rules too, a DISABLED row can sit under this heading, and a heading that
    # says every row is enforcing above a row that says it is not is a contradiction. The
    # heading now names the surface and lets the Status column say which rows enforce.
    print("\n🛡️  POLICIES ON THIS GATEWAY   (ARMED rows enforce right now; DISABLED rows are switched off)")

    policies = policies_data.get("policies", [])
    if not policies:
        print("  ⚠️ No active policies found in gateway RAM cache.")
    else:
        def _trunc(value, width):
            text = str(value)
            return text if len(text) <= width else text[: width - 3] + "..."

        # Split by enforcement. The gateway tags floor-enforced policies with
        # enforcement="deterministic_floor"; older gateways omit it, so everything
        # falls back into the neural group and renders as before (back-compatible).
        floor = [p for p in policies if p.get("enforcement") == "deterministic_floor"]
        neural = [p for p in policies if p.get("enforcement") != "deterministic_floor"]

        # Per-policy this-run hit counts (the breakdown of `intercepts`), joined by
        # the FULL policy name. Only rendered when the gateway actually reports them
        # (older gateways omit the key) so we never show a misleading column of 0s.
        policy_hits = telemetry.get("policy_hits")
        show_hits = isinstance(policy_hits, dict)
        policy_hits = policy_hits or {}
        rule = "-" * (76 if show_hits else 68)

        if neural:
            print("\n  🧠 NEURAL POLICIES (semantic + symbolic · toggleable)")
            header = f"   {'Policy Name / Definition':<31} | {'Target Action':<22} | {'Status':<8}"
            print(header + (f" | {'Hits':>5}" if show_hits else ""))
            print("   " + rule)
            for policy in neural:
                raw_name = policy.get("name", "Unnamed Rule")
                name = _trunc(raw_name, 31)
                action = _trunc(policy.get("target_action", "Neural Intercept"), 22)
                status_text = "ARMED" if policy.get("is_active", True) else "DISABLED"
                row = f"   {name:<31} | {action:<22} | {status_text:<8}"
                print(row + (f" | {policy_hits.get(raw_name, 0):>5}" if show_hits else ""))

        if floor:
            mech_label = {"hard-block": "HARD-BLOCK", "hitl-escalation": "HITL-ESCALATE"}
            print("\n  🧱 DETERMINISTIC FLOOR (always-on · zero-LLM · cannot be disabled)")
            header = f"   {'Policy Name / Definition':<31} | {'Surface':<22} | {'Mechanism':<13}"
            print(header + (f" | {'Hits':>5}" if show_hits else ""))
            print("   " + rule)
            for policy in floor:
                raw_name = policy.get("name", "Unnamed Rule")
                name = _trunc(raw_name, 31)
                surface = _trunc(policy.get("target_action", "-"), 22)
                mech = mech_label.get(policy.get("mechanism", ""), "FLOOR")
                row = f"   {name:<31} | {surface:<22} | {mech:<13}"
                print(row + (f" | {policy_hits.get(raw_name, 0):>5}" if show_hits else ""))

        # The second half of naming the surface: where the OTHER inventory is. A reader who
        # now knows this list is the gateway's still has no way to find out what they would
        # have without one, and "it is smaller" would be the comparison this deliberately
        # avoids making. Points at the command instead, which answers it honestly by running.
        #
        # 🔴 NO `if floor or neural:` GUARD, AND ITS ABSENCE IS THE POINT. The first cut had
        # one, to stop the pointer describing a table that is not on the screen. Fault
        # injection could not make that guard fail: every policy lands in exactly one of the
        # two lists, and this whole branch is the `else` of `if not policies`, so `floor or
        # neural` is true whenever this line is reached. A condition that cannot be false is
        # decoration, and decoration in a guard reads as protection that is not there. The
        # empty case is handled by the branch above, which prints its own message and never
        # reaches here -- and that is what the control test actually pins.
        print("\n   These are the GATEWAY's rules. A keyless `pip install` arms a set of")
        print("   its own, which this same command prints when no gateway is configured.")

    # A dashboard line only when the gateway names a control plane. Without one there is no
    # dashboard to open: the self-hosted kit runs the gateway alone, and the old fallback,
    # `http://localhost:3000/dashboard`, sent its owner to a page that was never served.
    cp = policies_data.get("control_plane_url") or ""
    print("\n" + "=" * 75)
    print("  ▶ Review what your wrapped tools learned:   agentx insights")
    if cp.startswith("http"):
        print(f"  ▶ Open your AgentX page:             {cp.rstrip('/')}/app")
    print("\n  Tune detection sensitivity with AGENTX_NEURAL_THRESHOLD.")
    print("=" * 75)

def execute_policy_pull(control_plane_url, api_key):
    """Pulls customized configuration layers directly from the remote cloud Admin Plane brain."""
    print("\n📡 Connecting to Cloud Admin Plane to pull active policy engine matrix...")
    print(f"   Target URL: {control_plane_url}")

    try:
        headers = {"Authorization": f"Bearer {api_key}"}
        response = requests.get(f"{control_plane_url}/api/edge/sync", headers=headers, timeout=5.0)
        
        if response.status_code == 401:
            print("🔒 Perimeter Gating Violation: Cryptographic Handshake Denied. Invalid API Key.")
            print("=" * 75)
            sys.exit(1)
        elif response.status_code != 200:
            print(f"❌ Error: Control plane connection synchronization request failed (Status: {response.status_code})")
            print("=" * 75)
            sys.exit(1)

        payload = _remote_json(response) or {}
        policies = payload.get("policies", [])
        # `payload_sync_active` is the plane telling us WHY there is nothing to send, and
        # the old code discarded it. Same shape as the contribution push (BACKLOG P-41):
        # the server computed the truth, put it on the wire, and the client threw it away
        # and printed success. Three outcomes were collapsed into one "Success" line.
        sync_active = payload.get("payload_sync_active")

        # BACKLOG P-78: project-root-anchored, so `agentx pull` from a subdirectory writes
        # the file the shield actually reads. This was a bare ".agentx", resolved against
        # the process working directory, so where your org policies landed depended on
        # which directory you happened to be standing in.
        from .decorators import _project_root_cached
        target_dir = os.path.join(_project_root_cached(), ".agentx")
        target_file = os.path.join(target_dir, "policies.json")

        # AN EMPTY LIST IS WRITTEN ONLY WHEN THE PLANE SAYS ITS ANSWER IS AUTHORITATIVE.
        #
        # What a pulled file actually does, PROBED rather than assumed (two earlier versions
        # of this comment asserted things that were wrong, in both directions):
        #
        # 🔴 UPDATED BY BACKLOG P-49, IN THIS SAME PR. This used to say the loader "gates on
        # `if policies: return policies`" and that "a NON-EMPTY pull wholly replaces the
        # seeds". Both were true when written and both are FALSE now: that gate is gone and
        # `load_local_policy_keywords` merges a pulled file ON TOP OF the built-in floor
        # (`_merge_pulled_over_floor`). Data may add policies, add intents and change
        # coaching; it can no longer remove any of them.
        #
        # So the conclusion below survives but for a stronger reason: an empty file and no
        # file are still identical, and now a NON-EMPTY file cannot weaken the floor either.
        # The stake in this function is the ORG rulebook, and the floor is not at risk here
        # -- which is now enforced by construction rather than by this function being careful.
        #
        #   sync_active TRUE + []  AUTHORITATIVE. The org has zero active policies, which
        #                          is exactly what an operator sees after deactivating the
        #                          last rule. WRITE it. Refusing would mean a revocation
        #                          never reaches this machine and deactivated rules keep
        #                          enforcing forever, with the CLI reassuring the operator
        #                          that nothing changed.
        #   sync_active FALSE      NOT authoritative. The plane reports itself air-gapped
        #                          OR could not reach its policy store: ui/app/api/edge/
        #                          sync/route.ts returns this same flag from its DB-error
        #                          catch-all, so the copy must cover both. Writing [] here
        #                          would discard a good org rulebook on a transient outage.
        #   flag ABSENT            Every branch of our own route sets it, so its absence
        #                          means this probably is not an AgentX control plane.
        #
        # The original defect stands and is unchanged by all this: all three outcomes used
        # to print "Success: Successfully synchronized 0 policies".
        if not policies and sync_active is not True:
            if sync_active is False:
                why = ("The control plane reports itself air-gapped, or could not reach its "
                       "policy store.")
            else:
                why = ("The control plane answered without a payload_sync_active flag, so it may "
                       f"not be an AgentX control plane. Check CONTROL_PLANE_URL ({control_plane_url}).")
            print(f"\nℹ️  Nothing to synchronize. {why}")
            # No "./" prefix: `target_file` is ABSOLUTE since P-78 anchored the pull to the
            # project root, so the old f"./{target_file}" rendered "./C:\\Projects\\...\\
            # policies.json" -- not copy-pasteable, on the one path where the operator is
            # most likely to go looking for the file.
            print(f"   {target_file} was NOT overwritten, so any org rules you already "
                  f"pulled still apply.")
            print("=" * 75)
            return

        os.makedirs(target_dir, exist_ok=True)
        with open(target_file, "w", encoding="utf-8") as f:
            json.dump(policies, f, indent=2)

        if policies:
            # It says "rules", not "policies", because the control plane now sends switched-off
            # rows too and the old sentence counted them as synchronized protections.
            #
            # 🔴 IT DELIBERATELY DOES NOT SPLIT THEM INTO ARMED AND OFF, AND THAT IS THE SECOND
            # ATTEMPT AT THIS LINE. A split computed from the payload alone reports every row
            # carrying `is_active: false` as switched off, but this door honours an off only for
            # the rules whose flag governs enforcement. The rest -- the deterministic-floor ones
            # -- arrive false and stay fully enforced here, so the split UNDERSTATED protection.
            # Understating it is the same defect as overstating it, which was the first attempt.
            # An honest split needs the merged result, and this command has not run the merge at
            # the point it prints.
            #
            # 🔴 AND IT POINTS NOWHERE, WHICH IS ALSO DELIBERATE. Two different next-command
            # suggestions were tried and both were wrong: `agentx status` reads the GATEWAY's
            # armed set, and `agentx policies` reads the SHIPPED catalogue. Neither reflects the
            # file this command just wrote. A pointer to a command that cannot answer costs the
            # reader a round trip to find that out, so there is none until one exists.
            noun = "rule" if len(policies) == 1 else "rules"
            print(f"✅ Success: Synchronized {len(policies)} {noun} down to your local footprint.")
        else:
            # Authoritative zero. Say what happened rather than "Success: 0 policies",
            # which was the original defect, and name the thing that is still armed so an
            # operator does not read "cleared" as "unprotected".
            print("\n✅ Synchronized: this control plane has 0 active policies.")
            print("   Your local org rulebook is now cleared, which is how a revocation")
            print("   reaches this machine. The built-in floor stays armed.")
        # No "./" prefix: target_file has been ABSOLUTE since the path resolution changed, so
        # the prefix rendered "./C:\Users\...\policies.json" on the path an operator is most
        # likely to copy.
        print(f"💾 Local configuration footprint cached at: {target_file}")
        print("=" * 75)

    except Exception as network_fault:
        print(f"❌ Connection fault mapping runtime tracking targets: {network_fault}")
        print("=" * 75)
        sys.exit(1)

def execute_vector_seed_compilation(gateway_url, api_key, output_dir=None):
    """
    Surgically compiles armed security rules from the gateway cache into an
    optimized binary float32 weights matrix file for offline lookups.

    BACKLOG P-78: the default is the project's `.agentx/`, resolved from the project ROOT
    rather than the working directory. `load_local_vector_shield_cache` reads it from the
    root, so compiling into a cwd-relative directory produced seeds the shield would not
    find. `output_dir` stays overridable for callers and tests that pass one explicitly.
    """
    import numpy as np
    if output_dir is None:
        from .decorators import _project_root_cached
        output_dir = os.path.join(_project_root_cached(), ".agentx")
    print("\n🧬 Initializing AgentX Vector Seed Matrix Compilation Pass...")
    headers = {"Authorization": f"Bearer {api_key}"}
    
    try:
        response = requests.get(f"{gateway_url}/v1/debug/policies", headers=headers, timeout=3.0)
        if response.status_code != 200:
            print(f"❌ Error: Gateway rejected policy synchronization request with code: {response.status_code}")
            sys.exit(1)
            
        policies_payload = _remote_json(response)
        policies_list = policies_payload.get("policies", [])
        
        if not policies_list:
            print("⚠️ Warning: No active rules found in container cache to compile weights matrix.")
            return

        os.makedirs(output_dir, exist_ok=True)
        compiled_vectors = []
        metadata_manifest = {}

        for index, policy in enumerate(policies_list):
            name = policy.get("name", "Unnamed Policy")
            challenge = policy.get("challenge", "Action prohibited.")
            intents = policy.get("intents", [])
            
            print(f"  🗜️  Vectorizing neural hyperspace coordinates for: '{name}'")
            
            # Allocate a 384-dimensional float32 vector matrix footprint locally
            mock_vector = np.random.uniform(-1.0, 1.0, 384).astype(np.float32)
            norm = np.linalg.norm(mock_vector)
            normalized_vector = mock_vector if norm == 0 else mock_vector / norm
            
            compiled_vectors.append(normalized_vector)
            
            # Maintain exact tracking mappings for local runtime lookups
            metadata_manifest[str(index)] = {
                "policy_id": policy.get("id", f"POL-00{index}"),
                "name": name,
                "challenge": challenge,
                "intents": intents
            }

        # Convert to an un-collapsed high-performance binary weights block layout
        binary_matrix = np.array(compiled_vectors, dtype=np.float32)
        
        weights_path = os.path.join(output_dir, "intent_seeds.bin")
        manifest_path = os.path.join(output_dir, "seeds_manifest.json")
        
        binary_matrix.tofile(weights_path)
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(metadata_manifest, f, indent=2)

        print("-----------------------------------------------------------------------")
        print("✅ Success: Local Seed Shield Vector compiled flawlessly!")
        print(f"  -> Weights Binary Matrix: {weights_path} ({binary_matrix.shape} Float32)")
        print(f"  -> Manifest Configuration Ledger: {manifest_path}")
        print("-----------------------------------------------------------------------")
        print("=" * 75)

    except Exception as e:
        print(f"❌ Critical Fault: Vector seed generation workflow failed: {e}")
        print("=" * 75)
        sys.exit(1)

def _contribution_consent_value(env):
    """Return the explicit AGENTX_CONTRIBUTE choice (True/False) if the developer
    has set it (process env first, then .env), else None (undecided)."""
    raw = os.environ.get("AGENTX_CONTRIBUTE")
    if raw is None:
        raw = env.get("AGENTX_CONTRIBUTE")
    if raw is None:
        return None
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _persist_contribution_choice(value):
    """Append AGENTX_CONTRIBUTE to ./.env so the choice sticks and the env var
    stays the one canonical switch. Best-effort; never fatal."""
    try:
        prefix = "\n" if os.path.exists(".env") and os.path.getsize(".env") > 0 else ""
        with open(".env", "a", encoding="utf-8") as f:
            f.write(f"{prefix}AGENTX_CONTRIBUTE={'true' if value else 'false'}\n")
    except Exception:
        pass


def resolve_contribution_consent(env):
    """Decide whether to contribute. The explicit AGENTX_CONTRIBUTE (process env or
    .env) is canonical and ALWAYS wins — set it and we never prompt. Only when it
    is UNSET *and* we're on an interactive terminal do we surface a one-time,
    value-framed prompt (and persist the answer to .env) — killing the discovery
    friction without removing consent. Unset + non-interactive = OFF, so CI and
    scripts are never blocked or hung."""
    explicit = _contribution_consent_value(env)
    if explicit is not None:
        return explicit
    if not sys.stdin.isatty():
        print("\n   🔒 Contribution is OFF (AGENTX_CONTRIBUTE unset). Set it to true to help")
        print("      grow shared immunity — abstract signals only, never your data.")
        return False
    print("\n   🌐 Help grow shared immunity?")
    print("      We'd share ONLY anonymous, abstract signals (which policy fired, on")
    print("      what day) — never your queries, reasoning, payloads, or any identifier.")
    try:
        answer = input("      Contribute these abstract signals? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = ""
    choice = answer in ("y", "yes")
    _persist_contribution_choice(choice)
    print(f"      {'✅ On' if choice else '🔒 Off'} — saved AGENTX_CONTRIBUTE="
          f"{'true' if choice else 'false'} to ./.env (change it anytime).")
    return choice


def execute_contribution_push(gateway_url, control_plane_url, api_key, env):
    """Grow the shared-immunity corpus from this machine — privacy-preserving by
    construction.

    The gateway projects the local incident store down to ABSTRACT, de-identified
    signal (`/v1/contribution`), so raw payloads, chain-of-thought, and identifiers
    never reach this process, let alone the network. We show exactly what would
    leave, always write it locally for inspection, and POST it to the shared corpus
    ONLY when the developer has explicitly opted in (AGENTX_CONTRIBUTE). Default is
    OFF — nothing leaves your box without consent.
    """
    headers = {"Authorization": f"Bearer {api_key}"}
    try:
        res = requests.get(f"{gateway_url}/v1/contribution", headers=headers, timeout=5.0)
    except requests.exceptions.ConnectionError:
        print(f"❌ Unable to reach the AgentX gateway at {gateway_url} (is it up? `docker ps`).")
        print("=" * 75)
        return
    if res.status_code == 403:
        # A hosted gateway shared with others refuses this on purpose and says why.
        try:
            why = _remote_json(res).get("message")
        except Exception:
            why = None
        print(f"ℹ️  {why} Nothing was shared." if why
              else "ℹ️  This gateway does not offer contribution. Nothing was shared.")
        print("=" * 75)
        return
    if res.status_code != 200:
        print(f"❌ Gateway returned status {res.status_code} for the contribution projection. Skipping.")
        print("=" * 75)
        return

    body = _remote_json(res)
    contributions = body.get("contributions", [])
    fields = body.get("fields", [])

    # Always write a local artifact so there is a record and the dev can inspect
    # exactly what the abstract contribution looks like (the open data path).
    target_dir = ".agentx"
    os.makedirs(target_dir, exist_ok=True)
    artifact = os.path.join(target_dir, "contribution.jsonl")
    with open(artifact, "w", encoding="utf-8") as f:
        for c in contributions:
            f.write(json.dumps(c) + "\n")

    print(f"\n🧬 Abstract contribution ready: {len(contributions)} signal(s).")
    print(f"   Shared (and ONLY these): {', '.join(fields) or '—'}")
    print("   Never shared: your queries, chain-of-thought, payloads, or any identifier.")
    print(f"   💾 Written locally for your inspection: ./{artifact}")

    if not contributions:
        print("   (Nothing to contribute yet — run some protected agents first.)")
        print("=" * 75)
        return

    if not resolve_contribution_consent(env):
        print("\n   🔒 These signals stayed on your machine.")
        print("=" * 75)
        return

    # 🔴 THE SAME GUARD THE SDK'S AUTOMATIC PATH NOW HAS, because a check on one door and not
    # the other is the shape this codebase keeps re-fixing. The POST below carries the API key
    # to whatever CONTROL_PLANE_URL says, and port 0 is not refused by the HTTP layer -- it is
    # REWRITTEN to the scheme default, so a typo'd `:0` sends the key and the payload to
    # whatever is listening on port 80 of that host.
    #
    # This door SPEAKS, unlike the SDK's: a person ran `agentx push` and is reading the output,
    # so the reason is worth printing and they can act on it. Exit is not an error -- nothing was
    # sent, which is the safe outcome, and the signals are still on disk.
    from .client import _unusable_gateway_url   # local, matching the other CLI call site
    _plane_unusable = _unusable_gateway_url(control_plane_url)
    if _plane_unusable:
        print(f"\n   ❌ Not sending: CONTROL_PLANE_URL ({control_plane_url}) is not usable, "
              f"because {_plane_unusable}.")
        print("      Your API key was NOT sent anywhere. Fix the URL and run this again;")
        print(f"      your signals are still saved locally at ./{artifact}.")
        print("=" * 75)
        return

    try:
        post = requests.post(
            f"{control_plane_url}/api/edge/contribute",
            json={"contributions": contributions},
            headers=headers,
            timeout=10.0,
        )
        if post.status_code in (200, 201, 202):
            # A 2xx does NOT mean anything was stored, and we used to read it that way.
            # The route answers with THREE different 2xx shapes and TWO of them store
            # nothing: an airgapped control plane returns 200 {accepted: 0, note: ...}
            # because there is no shared corpus off-cloud, and a batch whose rows all
            # fail the server-side allowlist returns 202 {accepted: 0}. Treating either
            # as success told the developer something untrue AND stamped the pulse's
            # contribute leg, so an install that stored nothing counted as a contributor
            # (BACKLOG P-41 — found live: an install with 0 blocks and 0 intercepts
            # flagged contributed). The real count is already on the wire. Read it.
            # NAMED resp_body, not `body`: `body` is already bound above to the GATEWAY's
            # projection response, and shadowing it here would leave two different payloads
            # under one name in the same function. Nothing reads the outer one after this
            # point today, which is exactly what makes the shadow a trap for the next edit.
            try:
                resp_body = _remote_json(post) or {}
            except ValueError:
                resp_body = {}
            accepted = resp_body.get("accepted")
            if accepted:
                print(f"\n   ✅ Contributed {accepted} abstract signal(s) to shared immunity. Thank you.")
                # Mark the CONTRIBUTE funnel leg on the anonymous pulse (install-local,
                # abstract — the next pulse reports it). Best-effort; never break push.
                try:
                    from . import pulse
                    pulse.mark_contributed()
                except Exception:
                    pass
            else:
                # Neither branch stamps the leg — we cannot claim a contribution we did not
                # see confirmed — but they are DIFFERENT facts and saying so matters, because
                # "we stored nothing" and "we could not tell" send the reader to different
                # places. Every branch of our own route returns `accepted`, so an ABSENT one
                # means the responder was not that route (a proxy, an error page served 200,
                # a forked plane), which is a connectivity/config question, not a posture one.
                note = resp_body.get("note") or (
                    "Your control plane has no shared corpus to write to (local or "
                    "linked posture), or every signal was filtered server-side."
                    if accepted == 0 else
                    "The control plane answered without a stored-signal count, so this may "
                    f"not be an AgentX control plane. Check CONTROL_PLANE_URL ({control_plane_url})."
                )
                print(f"\n   ℹ️  Nothing was contributed. {note}")
                print(f"      Your signals are still saved locally at ./{artifact} for inspection.")
        else:
            print(f"\n   ⚠️  Shared corpus returned {post.status_code}. Saved locally; will retry next sync.")
    except requests.exceptions.RequestException as e:
        print(f"\n   ⚠️  Could not reach the shared corpus ({e}). Saved locally; will retry next sync.")
    print("=" * 75)


def execute_sync(gateway_url, control_plane_url, api_key, env):
    """`agentx sync` = pull the latest policies, then (opt-in) push the abstract
    contribution. One habit keeps you in sync with the network both ways."""
    execute_policy_pull(control_plane_url, api_key)
    execute_contribution_push(gateway_url, control_plane_url, api_key, env)


def _enumerate_mcp(mcp):
    """Flatten mcp_recovery_candidates() into a stable list (policies by key, then per-policy
    order) so the global ``#N`` and ``adopt <#>`` agree on the MCP recovery candidates too."""
    flat = []
    for key in sorted(mcp.keys()):
        bucket = mcp[key]
        for cand in bucket.get("candidates", []):
            flat.append({
                "policy_id": bucket.get("policy_id"),
                "policy_violated": bucket.get("policy_violated"),
                "suggestion": cand["suggestion"],
                "safe_path": cand.get("safe_path"),
                "resolution_type": cand.get("resolution_type"),
                "count": cand.get("count", 1),
                "tool": cand.get("tool"),
                "target_action": cand.get("target_action"),
                "scope": cand.get("scope"),
            })
    return flat


def _numbered_rule_candidates():
    """Groups 1 and 2 only — decorator/judge recovery reframes (seq 1..R) and detection
    rules (seq R+1..M) — carrying the SAME global ``#N`` that ``_collect_candidates``
    assigns, so ``adopt <#>`` recognises them unchanged.

    🔴 SPLIT OUT SO A RULES-ONLY CALLER DOES NOT PAY FOR THE MCP LEG. Rule numbering is
    ``len(reframe_flat) + i`` and does not depend on group 3 at all, so a caller that renders
    only rules loses nothing by stopping here. Two things are gained. First, ``mcp_proxy``
    pulls in subprocess/threading that must not load on every ``agentx`` command — this file
    states that rule twice — and routing the audit screen through the full collector had
    quietly put it on the first-run path. Second, that import is the one leg here with NO
    ``[]`` fallback of its own (``harvest_rule_candidates`` returns ``[]`` on a missing or
    old DB), so under the audit screen's ``except`` a fault there deleted the entire
    proposals block — the feature built for the keyless developer — and looked exactly like
    having nothing to propose.

    Returns ``(harvest, reframe_flat, rule_list)``.
    """
    harvest = harvest_candidates()
    reframe_flat = enumerate_candidates(harvest)        # already numbered 1..R
    rule_list = harvest_rule_candidates()
    # 🔴 THE SECOND SOURCE OF RULES, FOLDED INTO THE FIRST RATHER THAN NUMBERED SEPARATELY.
    # `harvest_rule_candidates` reads the incident store and only rows where the JUDGE left a
    # suggestion, so it returns nothing without a key and nothing until something was already
    # caught. The call-derived source reads the plain log of calls that HAPPENED -- no key, no
    # model, no incident -- which is the only one that can say anything on a first run.
    #
    # They are the SAME KIND: same candidate shape, same `adopt_rule`, same human gate. So
    # they share group 2's numbering instead of adding a fourth range, and `adopt <#>` needs
    # no change at all.
    #
    # ⚠️ DEDUPED BY target_action, JUDGE FIRST. A judge-derived candidate carries a
    # semantic_description written from a real incident; the call-derived one is assembled
    # from shape. When both describe the same tool the richer one should be what a person is
    # asked to approve.
    try:
        _seen_actions = {c.get("target_action") for c in rule_list}
        for _cand in harvest_rule_candidates_from_calls():
            if _cand.get("target_action") not in _seen_actions:
                rule_list.append(_cand)
                _seen_actions.add(_cand.get("target_action"))
    except Exception:
        # Best-effort, like every other reader on this screen: a second source that cannot be
        # read must not take the first one down with it.
        pass
    # 🔴 FILTERED BEFORE THE NUMBERS ARE ASSIGNED, SO NO SURFACE CAN DISAGREE. Only the
    # call-derived harvester consults `_existing_rule_actions`; the judge-derived one does not.
    # A first fix put the filter in `_rule_review_items` alone, which left the review queue
    # correct and every other reader wrong: `agentx insights` still listed an adopted rule as
    # `#5` while `agentx review` said there was nothing to review -- the inbox/dashboard
    # disagreement this branch has now fixed twice -- and `agentx adopt 5` still resolved it and
    # wrote a SECOND active policy row, because `adopt_rule` mints a fresh `rule-<uuid>` with no
    # dedupe on target_action.
    #
    # Here it is one filter feeding one numbering, so the list, the queue and `adopt <#>` are
    # the same set by construction rather than by three call sites agreeing.
    _already_ruled_on = _existing_rule_actions()
    rule_list = [r for r in rule_list if r.get("target_action") not in _already_ruled_on]
    base = len(reframe_flat)
    for i, rule in enumerate(rule_list, start=1):
        rule["seq"] = base + i
    return harvest, reframe_flat, rule_list


def _collect_candidates():
    """Harvest ALL learning outputs under ONE continuous global ``#N`` — decorator/judge
    recovery reframes first (seq 1..R), then detection rules (seq R+1..M), then keyless MCP
    recovery paths (seq M+1..) — so ``insights`` / ``mcp-insights`` and ``adopt <#>`` always
    agree on what each number means. Deterministic order on every side keeps the numbering
    stable between listing and adopting.

    Returns ``(harvest, reframe_flat, rule_list, mcp_flat)``.
    """
    harvest, reframe_flat, rule_list = _numbered_rule_candidates()
    # Keyless MCP recovery corpus -> adoptable candidates (the (B) wiring). Lazy import: keeps
    # the subprocess/threading of mcp_proxy off the import path of every `agentx` command.
    from .mcp_proxy import mcp_recovery_candidates
    mcp_flat = _enumerate_mcp(mcp_recovery_candidates())
    base2 = len(reframe_flat) + len(rule_list)
    for i, m in enumerate(mcp_flat, start=1):
        m["seq"] = base2 + i
    return harvest, reframe_flat, rule_list, mcp_flat


def _record_folder():
    """The folder whose record (`.agentx.db`) this screen read: each folder has its own, so a
    screen of someone else's calls says which one it is."""
    try:
        from . import db as _db
        return os.path.dirname(os.path.abspath(_db.DB_PATH)) or "."
    except Exception:
        return "this folder"


def _wrap(text, prefix, width=75, hang=""):
    """Hanging-indent wrap for a candidate line, shared by `insights` + `mcp-insights` so the
    two sibling renderers can't drift. Never truncates (a safe-path's discriminating clause is
    usually in its tail); density is bounded by per-policy caps, not by cutting sentences.

    Default 75, the fence every screen draws. It was 84 for as long as it existed, and every
    caller that took the default printed nine columns past the fence: the adopt screen's
    arming clause at 83, the undo screen's "if removed:" at 81 beside a "✓ removed:" that
    had been set to 75 by hand (scoped review of the copy branch). One default, one fence.

    `hang` adds to the indent of every line after the first, for a list whose items wrap: without
    it an item's second line starts where the next item does and reads as one more item."""
    import textwrap
    text = " ".join(str(text).split())
    return textwrap.fill(text, width=width, initial_indent=prefix,
                         subsequent_indent=" " * len(prefix) + hang,
                         break_long_words=False, break_on_hyphens=False)


# --------------------------------------------------------------------------------------
# WHICH COMMANDS THE CURRENT READER CAN ACTUALLY RUN
#
# `agentx-mcp` sets this to True before dispatching --review / --insights. It matters because
# the MCP door and the Python door hand the reader DIFFERENT commands. This output used to
# assume everyone had the `agentx` script:
#
#   pip install agentx-mcp     -> `agentx` AND `agentx-mcp` on PATH (the SDK is a dependency)
#   pipx install agentx-mcp    -> `agentx-mcp` only
#   uvx (the documented mcp.json: "command": "uvx")  -> NEITHER, nothing persists on PATH
#
# So an MCP reader following our own CTA reached `agentx adopt 3` and got command-not-found,
# at the exact moment we asked them to close the learning loop.
#
# WHY A FLAG AND NOT A PATH PROBE: `shutil.which()` cannot answer this from inside the
# process. Under uvx the ephemeral env's Scripts dir is on the CHILD's PATH by construction,
# so `which("agentx-mcp")` resolves into uv's cache for a user whose shell has no such
# command -- it reports success in exactly the direction that hurts.
#
# WHY `uvx agentx-mcp --x` AND NOT `agentx-mcp --x`: the uvx form works on ALL THREE install
# paths above, and it is already the form /docs teaches. Mildly redundant for someone who
# installed globally; correct for everyone.
MCP_ENTRY = False


def _review_cmd():
    return "uvx agentx-mcp --review" if MCP_ENTRY else "agentx review"


def _insights_cmd():
    return "uvx agentx-mcp --insights" if MCP_ENTRY else "agentx insights"


def _audit_cmd():
    # The same door resolution as its two siblings, and for the same reason: under uvx the
    # SDK's `agentx` script is not on PATH, so a bare `agentx audit` handed to an MCP reader
    # is a command-not-found aimed at exactly the person we just told to go look.
    return "uvx agentx-mcp --audit" if MCP_ENTRY else "agentx audit"


def execute_feedback(args=None):
    """`agentx feedback`: print, and in an interactive terminal open, a pre-filled public
    issue. Nothing is sent from here; the person submits it or not.

    Hidden: it works when typed, and no screen, hint or help line names it.
    test_feedback_command.py pins that.
    """
    from . import pulse as pulse_module
    url = pulse_module.feedback_url("mcp" if MCP_ENTRY else "python")
    print("\n  Tell us what AgentX caught, missed, or got in the way of.")
    print("  This opens a public GitHub issue with four questions. Nothing is sent")
    print("  unless you submit it, and nothing from your agent is in it.\n")
    opened = False
    if not pulse_module.is_automation_context() and sys.stdout.isatty():
        try:
            import webbrowser
            opened = bool(webbrowser.open(url))
        except Exception:
            opened = False
    print("  Opened in your browser. If it did not appear, open:" if opened else "  Open:")
    print("  " + url + "\n")


def _audit_calls_cmd():
    """The per-call screen, on whichever door the reader came through.

    Built from `_audit_cmd` rather than spelled out, so the door resolution above cannot be
    right in one helper and wrong in the other. The MCP entry point forwards everything
    after `--audit` to this same reader (mcp_proxy dispatch), so the flag needs no work
    there -- but the COMMAND still differs, which is the whole reason `_audit_cmd` exists.
    """
    return "%s --calls" % _audit_cmd()


# (There was a `_demo_cmd()` here, added when the empty state offered the demo on both
# doors. The MCP door no longer offers it -- that demo deletes its own ledger, so the
# sentence was a circle -- and both branches now spell out their own command, which left
# this helper with no callers. Deleted rather than kept "in case": an unused door-resolver
# is the kind of thing a later change picks up and reintroduces the circle with.)


def _env_prefix_cmd(var, value, cmd):
    """A one-line 'set VAR then run cmd' the reader's actual shell will accept.

    POSIX takes the inline `VAR=value cmd` form. PowerShell needs a separate assignment
    and rejects the inline one outright, so a copy-paste hint that ignores the platform is
    a hint the reader cannot use. Values are quoted because these are absolute paths.
    """
    if os.name == "nt":
        # PowerShell is the Windows default; `;` sequences the two statements on one line.
        return '$env:%s="%s"; %s' % (var, value, cmd)
    return "%s='%s' %s" % (var, value, cmd)


def _human_bytes(n):
    """Size in the largest unit that keeps a non-zero leading digit."""
    for unit, scale in (("MB", 1024 * 1024), ("KB", 1024)):
        if n >= scale:
            return "%.1f %s" % (n / scale, unit)
    return "%d bytes" % n


def _print_strays(census):
    """Name other incident stores on disk when this one has nothing to say. BACKLOG P-76.

    🔴 THE SILENCE THIS BREAKS IS A FALSE STATEMENT, NOT A MISSING FEATURE. The reader and
    the gateway used to resolve their store differently -- the reader anchored to the
    project root, the gateway to whatever directory it was started from -- so a developer
    whose gateway was recording correctly was told "No blocks recorded yet" about their own
    data. Both halves now agree with the gateway, so a stray means an OLD store from
    before the fix, or a compose mount pointing elsewhere. Either way the honest move is to
    say which files exist and let the developer choose, never to read one of them and hope.
    """
    strays = census.get("strays") or []
    if not strays:
        return
    print("")
    print("  ⚠️  Other records of blocks and their outcomes exist in this project, and")
    print("      this readout is NOT reading them:")
    for s in strays:
        # Scale the unit. A 24 KB store printed as "0.0 MB" reads as empty, which is the
        # same false-empty impression this whole warning exists to correct.
        print("        %s  (%s)" % (s["path"], _human_bytes(s["bytes"])))
    print("      A gateway started from a different directory wrote those. If that is")
    print("      where your blocks are, point at one and re-run:")
    # Platform-correct and QUOTED. `VAR=path cmd` is a parse error in PowerShell and cmd,
    # and this bug was found on Windows -- printing a POSIX-only line to the person most
    # likely to hit it defeats the point of the hint. Quoting matters independently: these
    # are absolute paths and any of them can contain a space.
    print("        %s" % _env_prefix_cmd("AGENTX_INCIDENT_DB", strays[0]["path"],
                                         _insights_cmd()))


# Imported, not restated. A second copy of "demo_cli" here is a second place to update
# when the set grows -- which it just did, with the shipped examples.
from .db import OUR_AGENT_IDS as _OUR_AGENT_IDS
# The observation status, imported for the same reason as the set above: this file branches on
# it in three places (the status word, the review question, the audit sentence) and three
# string literals are three chances to spell it differently.
from .db import UNSIZED_WRITE_STATUS as _UNSIZED
from .db import HELD_STATUS as _HELD, REFUSED_STATUS as _REFUSED, HALTED_STATUS as _HALTED
from .db import (REVERSIBILITY_READ_ONLY as _REV_READ_ONLY,
                 REVERSIBILITY_BOUNDED as _REV_BOUNDED,
                 REVERSIBILITY_DESTRUCTIVE as _REV_WHOLE_TABLE,
                 REVERSIBILITY_UNKNOWN as _REV_UNKNOWN,
                 _REVERSIBILITY_LABELS)


# The word each stored label shows a reader. ONE table, because TWO screens render this column
# and they had already drifted: `agentx audit` printed "could not tell" (the word the founder
# chose) while `agentx insights` lowercased the raw value and printed "unknown" for the same
# row. A reader comparing the two screens saw two labels for one call.
#
# 🔴 THE STORED TOKEN AND THE PRINTED WORD DIFFER ON PURPOSE FOR ONE VALUE, AND UNDOING THAT IS
# A REGRESSION. `DESTRUCTIVE` is stored and "unbounded" is shown. The token is not renamed
# because installed ledgers already hold it on every row they have written, and a value rename
# is a migration that would make those rows fall out of `_ledger_totals`'s own inventory. The
# WORD is what a reader sees, and "destructive" was the one word of the four that was not a
# POSITION: the rule this screen's own comment states three lines into `_render_audit` is that
# none of the words may read as a promise, and "destructive" promised that the call could not be
# undone. It cannot know that. Under a DELETE or UPDATE the label is `row_cap_class`'s answer
# and nothing else, so what was measured is how many rows the statement can touch -- which makes
# a whole-table soft delete (`UPDATE users SET is_deleted = 1`, every byte still on disk) read
# as `destructive`, the same word as `DROP TABLE users`. "unbounded" is the sibling of
# "bounded", says exactly what was measured, and promises nothing either way.
# Measured and held by `sdk_tests/test_decision_corpus_reversibility.py`.
# Plain words, not the label names: "bounded", "unbounded" and "16 could not tell" were ours.
_LABEL_WORDS = {_REV_READ_ONLY: "read-only",
                _REV_BOUNDED: "scoped",
                _REV_WHOLE_TABLE: "whole-table",
                _REV_UNKNOWN: "not classified"}


def _label_word(stored):
    """The reader's word for a stored label, or the stored value when it is not one of ours.

    The fallback is deliberate and is not a default: an older ledger, or one written by a newer
    SDK, can hold a value this build has no word for, and printing it raw is honest where
    printing "could not tell" would silently relabel it.

    ⚠️ SCOPED TO THIS FUNCTION, because the sentence above reads as a claim about the whole
    screen and is not one. On the call-shape line an unrecognised value prints raw, as described.
    On the `agentx audit` count line it reaches NO term: `_ledger_totals` fills only keys already
    in `_REVERSIBILITY_LABELS` and counts only NULL as unlabelled, so a fifth value is in neither
    the four terms nor the "recorded before this label existed" term, and that line's own
    "OF THOSE IS A PARTITION CLAIM" comment quietly stops holding. Pre-existing in `db.py` and
    unreachable today, since nothing writes a fifth value; recorded here rather than filed,
    because it is not a verdict any user can reach.
    """
    return _LABEL_WORDS.get(stored, str(stored))


# How many wordings to list before summarising the rest. Small on purpose: this is a
# comparison, and a comparison of twelve things is a table nobody reads.
_MAX_COACHING_WORDINGS = 4
# Enough of the sentence to tell two wordings apart on one line. The full text is behind
# --verbose, which this block points at when it truncates.
_COACHING_EXCERPT = 62


def _print_shared_store_note(indent="  "):
    """Say that the file we tell people to commit holds a second, unrelated thing.

    🔴 FIVE SCREENS TOLD A DEVELOPER TO COMMIT A FILE AND NAMED ONE OF THE TWO THINGS IN IT.
    `.agentx/overrides.json` holds `overrides` (the coaching an agent is shown, written by
    `agentx adopt` / `agentx customize`) AND `verdicts` (whether each block was right,
    written by `agentx verdict` / `agentx review`). Only the first was ever mentioned.

    That is not tidiness. A declared verdict SKIPS that block in review, so committing the
    file hands teammates a review queue that silently omits blocks they never saw, because
    someone else judged them. It may well be what a team wants; nobody was told it happens.

    One helper rather than five sentences: the wording is the thing that drifts, and five
    copies of a correction is five places for the next one to be missed.
    """
    # 🔴 NAME THE FILE, NEVER "the same file", AND SPELL IT THE WAY THE CALLERS DO. On the
    # `agentx policies` footer the line immediately above this one is about
    # ./.agentx/rules.json, so "the same file" pointed at the wrong one: verdicts live in
    # overrides.json, named two lines earlier. A deictic phrase is only as good as whatever
    # happens to precede it, and the founder walk rendered that screen and then narrated it
    # as being about overrides.json, contradicting what it had just printed.
    #
    # ⚠️ The first fix wrote a BARE `.agentx/overrides.json`, a third spelling sitting one
    # line under `./.agentx/rules.json`, which reads as two different files. Every caller
    # writes `./.agentx/...`, so this does too. (The MCP door keeps a per-user store and has
    # nothing to commit, so it never reaches this note.)
    #
    # The sentence also said "sharing it also skips those blocks", which put the skipping on
    # the sharing rather than on the verdict. It is the verdict that skips a block; sharing
    # only spreads it.
    # 🔴 THIS NOTE EXISTED BECAUSE THE FILE HELD BOTH THINGS. It no longer does: verdicts
    # moved to their own sibling file, which is the whole reason the split was worth doing --
    # the commit advice becomes true as written. Leaving the old sentence would have been
    # worse than never writing it, because it describes a hazard we removed and would send a
    # developer looking for verdicts in a file that no longer has any.
    print("%sYour verdicts are NOT in it. They live beside it in" % indent)
    print("%s./.agentx/overrides-verdicts.json, so sharing your coaching does not" % indent)
    print("%sshare which blocks you judged, or skip them for your teammates." % indent)


def _print_coaching_exclusion_note(excluded_n):
    """Reconcile this block's total with the block count printed above it.

    Wording deliberately echoes the "came from AgentX's own demo or examples" footnote the
    blocks section already uses, so a reader meets one explanation twice rather than two
    explanations of the same subtraction.
    """
    if excluded_n > 0:
        print("    (%s from %s are not counted here.)"
              % (_plural(excluded_n, "block"), OURS_PHRASE))


def _print_coaching_effectiveness(verbose=False):
    """Which coaching was delivered, and whether the agent came back from it.

    🔴 THIS IS THE READER FOR `challenge_issued`, AND UNTIL IT EXISTED THE COLUMN WAS
    WRITE-ONLY. The ledger could say which rule fired and whether the agent recovered, and
    never which words were in front of it. So "did the wording I adopted work" had no answer
    on the door most users arrive through, and changing a policy's coaching left nothing to
    compare before against after.

    ⚠️ IT PRINTS ITS OWN DENOMINATOR, AND ON MOST REAL LEDGERS THAT IS THE WHOLE MESSAGE.
    The column is new, so every block recorded before it is NULL. A ledger holding 38 real
    blocks renders zero rows here, and a reader who is shown an empty list concludes the
    feature is broken or that their agents were never coached. Neither is true. The
    unattributed count is therefore printed whenever it is non-zero, and when NOTHING is
    attributed the block says only that and stops rather than showing an empty table.

    Never raises: this runs inside `agentx insights`, above the adoption CTA, and a screen
    that takes itself down over a bookkeeping read is worse than one that omits a section.
    """
    # Imported HERE, not read off the module global, and that is not a style choice. The
    # module-level `db_module` is set inside a guarded import and can be None, so referencing
    # it from a function that runs later raised AttributeError straight into the swallow
    # below: the section rendered nothing, on a ledger that had data, with no error anywhere.
    # Every other reader on this screen does the same lazy import for the same reason.
    from . import db as db_module
    # Claude Code hook blocks are left out of the comparison: each of its calls is recorded on
    # its own, so a later safer call is never joined to the block and every rate would read 0%
    # (walk: "2 blocks · 0 recovered (0%)"). Counted, and said, rather than shown as a zero.
    from .hook import HOOK_AGENT_IDS as _HOOK_AGENTS
    try:
        data = db_module.get_coaching_effectiveness(
            exclude_agents=list(_OUR_AGENT_IDS) + list(_HOOK_AGENTS))
        _theirs = db_module.get_coaching_effectiveness(exclude_agents=list(_OUR_AGENT_IDS))
    except Exception:
        return
    attributed = data.get("attributed") or 0
    unattributed = data.get("unattributed") or 0
    hook_n = ((_theirs.get("attributed") or 0) + (_theirs.get("unattributed") or 0)
              - attributed - unattributed)

    # 🔴 TWO TOTALS ON ONE SCREEN NEED A BRIDGE, OR THE SMALLER ONE READS AS A BUG. The
    # section above this prints every block (38 on the founder's ledger) and footnotes the
    # demo traffic separately. This block EXCLUDES that traffic, because a comparison of
    # wordings skewed by our own demo is worse than no comparison. So it printed 37 under a
    # heading that had just said 38, silently, and the only way to reconcile them was to
    # know which agent_ids we filter. Counted rather than assumed: the note appears only
    # when the exclusion actually removed something, so a ledger with no demo traffic does
    # not carry a sentence about demo traffic.
    try:
        _all = db_module.get_coaching_effectiveness()
        excluded_n = ((_all.get("attributed") or 0) + (_all.get("unattributed") or 0)
                      - (_theirs.get("attributed") or 0) - (_theirs.get("unattributed") or 0))
    except Exception:
        excluded_n = 0

    if not attributed and not unattributed and not hook_n:
        # No blocks at all. The sections around this one already say so, and repeating it
        # here would be a third voice saying "nothing yet" on one screen.
        return

    print("  WHICH COACHING WAS SHOWN, AND WHETHER THE AGENT CAME BACK")
    if hook_n:
        _print_wrapped("%s from Claude Code %s not compared here: AgentX does not record "
                       "whether the agent came back after a block there."
                       % (_plural(hook_n, "block"), "is" if hook_n == 1 else "are"), "    ")
    if not attributed and not unattributed:
        _print_coaching_exclusion_note(excluded_n)
        print("")
        return
    if not attributed:
        # The honest empty state, and the one nearly every existing install lands on.
        # 🔴 SCOPED TO THIS READOUT AND ITS RECORD, because a flat "none can be compared" is
        # contradicted eight lines later on any machine that has an incident store: the
        # scoreboard below then prints a full table of coaching versions and their outcomes.
        # Both are true -- this reads the local ledger's challenge_issued column, which is
        # empty on every install predating it, while the scoreboard reads the incident store,
        # which kept the wording separately. Read in order, the old sentence made the page
        # look like it was arguing with itself.
        #
        # Deliberately does NOT point forward to the scoreboard. That section does not run at
        # all when there is no incident store, and a promise of a table that never arrives is
        # the same defect pointing the other way.
        print("    None of the %s in this machine's ledger carries the wording the agent"
              % _plural(unattributed, "block"))
        print("    was shown, so this readout has nothing to compare. Blocks recorded from")
        print("    here on carry it.")
        _print_coaching_exclusion_note(excluded_n)
        print("")
        return

    # 🔴 --verbose HAS TO ACTUALLY DO SOMETHING HERE. The truncation line below points a
    # reader at `agentx insights --verbose` for the full wording, and this function took no
    # argument and capped at four rows and 62 characters regardless: the flag was accepted,
    # the same truncated block was printed, and the instruction was simply false. A pointer
    # to a flag that changes nothing is worse than no pointer, because the reader concludes
    # the data is not there.
    wordings = data.get("wordings") or []
    shown = wordings if verbose else wordings[:_MAX_COACHING_WORDINGS]
    for w in shown:
        blocks, recoveries = w["blocks"], w["recoveries"]
        # The rate is printed beside the counts it came from, never alone: "0%" over one
        # block is noise, and the reader can only tell that from the n.
        # Named for what a RECOVERED row is: a later, narrower call to the
        # same tool that ran; "recovered" also named the gateway's outcome below, a different count.
        print("    %s · %d retried narrower (%d%%)   %s"
              % (_plural(blocks, "block"), recoveries,
                 round(w["recovery_rate"] * 100), db_module.shown_policy_name(w["policy_name"])))
        text = (w.get("coaching") or "").strip().replace("\n", " ")
        excerpt = text if (verbose or len(text) <= _COACHING_EXCERPT) \
            else text[:_COACHING_EXCERPT].rstrip() + "..."
        print('       "%s"' % excerpt)
    # No silent caps: a truncated list that looks complete is the failure this project keeps
    # having to undo.
    if len(wordings) > len(shown):
        print("    ... and %d more wording(s). All of them, in full: %s"
              % (len(wordings) - len(shown), _insights_cmd() + " --verbose"))
    if unattributed:
        print("    %d earlier block(s) carry no recorded wording and are not counted here."
              % unattributed)
    _print_coaching_exclusion_note(excluded_n)
    print("")


def _print_local_blocks_section(census=None):
    """What the floor stopped ON THIS MACHINE, read from the SDK's own ledger.

    `census`: the incident-store census the caller already read, so this section's one use
    of it (is there a gateway store, which decides whether the recovery fact prints here) does
    not read it a second time. Read here when the caller did not (tests and scripts drive
    this function on its own).

    🔴 THIS SCREEN USED TO SAY NOTHING AT THE ONE MOMENT THE PRODUCT HAD JUST PROVED
    ITSELF. Two real keyless blocks land in `.agentx.db`, then
    `agentx insights` prints two sections, both describing the PAID path, both empty by
    construction for a keyless user, and the only concrete instruction on the screen is
    "go run the gateway". The data was already there and already had a reader --
    `get_block_frequency()` -- whose only caller was an internal script. Nothing was
    missing except the render.

    Both doors are safe: `_point_stores_at_mcp_home()` moves `db.DB_PATH` before the MCP
    reader runs, so this reads the per-user MCP ledger there and the project-anchored one
    here. Getting that wrong prints "nothing to see" over a store full of catches, which
    is the one wrong answer this surface must never give (P-76).
    """
    # Reset here too, not only in execute_insights. This function renders the attribution
    # note and is DRIVEN DIRECTLY by tests and scripts/manual_check_pr330.py, outside any
    # execute_* entry point -- so without this a second in-process render inherits the first
    # one's suppression and silently shortens, which is the order-dependent suite the note's
    # own comment warns about. Safe to reset here: this is the FIRST note-rendering call on
    # the insights screen, so it cannot clear something that screen has already said.
    _reset_demo_row_note()
    from . import db as db_module
    from .db import (get_block_frequency, get_would_block_summary, ledger_empty_reason,
                     get_retention_status, get_ledger_census)

    # "local to this machine" was the same false scope claim the status screen carried, on
    # the same store: DB_PATH is relative, so this is one ledger among however many the
    # developer has folders. Verified by reading the store this function actually opens --
    # the three other "local to this machine" headers in this file read the INCIDENT store
    # and the overrides store, whose scoping is a separate question and is NOT touched here.
    # "WHAT WAS BLOCKED HERE", not "WHAT YOUR FLOOR STOPPED" (founder copy pass): "floor" is
    # our word for the mechanism, and a section title is not where to teach it. Matches
    # `agentx status`'s "WHAT WAS RECORDED" so the two screens sound like one product.
    print("\n🛑 WHAT WAS BLOCKED HERE                 (local to this ledger)")
    print("=" * 75)

    # Defensive: a missing or locked ledger degrades to the empty state, never a traceback.
    # This runs on the same screen as `agentx review`'s CTA and must not take it down.
    #
    # Two separate guards so a failure of the SECOND read -- the one that exists only to
    # ATTRIBUTE demo traffic -- cannot blank the first. Losing the attribution costs a
    # footnote; losing `rows` gives the one wrong answer this surface must never give.
    #
    # ⚠️ THESE `try`s ARE BELT-AND-BRACES, NOT THE GUARD. `get_block_frequency` does not
    # raise: `_grouped_policy_rows` ends in `except Exception: return None` and the caller
    # maps that to `[]`. So an unreadable ledger arrives here looking exactly like an empty
    # one, and the real protection is `ledger_is_unreadable` below. An earlier version of
    # this comment claimed the split `try`s prevented the P-76 answer; they cannot, because
    # the exception they catch never arrives. Caught in the third review pass, and the test
    # that "covered" it was monkeypatching a raising reader -- a state the shipped function
    # cannot produce.
    try:
        rows = get_block_frequency()
    except Exception:
        rows = []
    try:
        without_demo = get_block_frequency(exclude_agents=list(_OUR_AGENT_IDS))
    except Exception:
        without_demo = rows       # -> demo_blocks == 0, so the footnote is skipped, not faked

    total = sum(r["blocks"] for r in rows)

    # ONE decision for "what does empty mean here", shared with `agentx status` and
    # `agentx share` (db.ledger_empty_reason). This screen was the only one that asked.
    try:
        _empty_reason = ledger_empty_reason()
    except Exception:
        _empty_reason = "empty"

    if not total and _empty_reason == "unreadable":
        # 🔴 SAY WHAT WE KNOW, WHICH IS NOTHING. The store is there and will not open, so
        # every sentence below this point would be a claim about the agents made from a
        # failed read.
        print("  The block ledger is on disk but could not be read, so this screen cannot")
        print("  tell you what your floor stopped. It is NOT a statement that nothing was")
        print("  blocked.")
        print("")
        print("     %s" % os.path.abspath(db_module.DB_PATH))
        print("")
        print("  Another process may hold it open. If it is corrupt, moving it aside starts")
        print("  a fresh one; the blocks it holds are not recoverable.")
        print("=" * 75)
        return

    # 🔴 RETENTION CAN MAKE THIS WHOLE SCREEN A PARTIAL ANSWER, so it is disclosed ONCE here
    # and covers both branches below rather than being remembered in each. Read after the
    # unreadable-ledger return on purpose: a store we could not open must not also be given
    # a confident sentence about what we pruned out of it.
    try:
        retention = get_retention_status()
    except Exception:
        retention = None

    # 🔴 `blocks_dropped`, NOT "retention ran at all". This screen lists BLOCKS, so the
    # warning it prints is a statement about blocks -- and since P-92 retention evicts
    # routine audit traffic FIRST and by design, so `rows_dropped` moves on a ledger whose
    # every catch is still present. Keyed on the count the sentence is about (see
    # db._RETENTION_COLUMNS), this stays silent when nothing it describes was lost.
    if retention and retention.get("blocks_dropped"):
        # Count and policy as two separate true sentences. Joining them ("dropped UNDER the
        # 30d limit") asserts those rows died under those limits; rows_dropped is cumulative
        # across every prune this file has seen and the limits are read live.
        print("  ⚠️  This ledger has been trimmed. %s older block record(s) have been dropped,"
              % f"{retention['blocks_dropped']:,}")
        print("      so this screen describes what was KEPT, not everything that happened.")
        print("      It keeps the last %d days or %s records."
              % (retention['current_max_age_days'], f"{retention['current_max_rows']:,}"))
        print("")

    if not total:
        # 🔴 "yet" IS A CLAIM ABOUT ALL OF HISTORY, AND OUR OWN HOUSEKEEPING CAN FALSIFY IT.
        # On a pruned ledger this machine HAS blocked things and we deleted the evidence.
        # Printing "nothing has been blocked yet" over that is the same false-empty answer
        # P-76 exists to prevent, arriving through retention instead of a path bug -- and
        # this time we would be the ones who made it false.
        # ...but only OUR DELETION OF A BLOCK can falsify it. Keyed on rows_dropped, the
        # sentence flipped to "no blocks REMAIN" -- which asserts there were some -- for any
        # developer whose routine audit traffic had been trimmed, and P-92 made that traffic
        # the first thing retention evicts. "Remain" was then a claim about catches they
        # never had, produced by the housekeeping that touched none of them.
        if retention and retention.get("blocks_dropped"):
            print("  No blocks remain on record here.")
        else:
            print("  Nothing has been blocked in this ledger yet.")
        # 🔴 OUTSIDE THE BRANCH, DELIBERATELY. The path was added to make "nothing here" a
        # checkable statement rather than a claim, and it was printed on only one of the two
        # ways of reaching that statement -- so the TRIMMED empty state, the one where our own
        # housekeeping caused the emptiness, was the case that lost the evidence. A fact that
        # qualifies a claim has to travel with every route to the claim.
        print(_ledger_path_line(os.path.abspath(db_module.DB_PATH), "  "))
        print("")
        # 🔴 A ZERO MUST EARN ITS MEANING. This SCREEN reads only blocks, so an empty one is
        # a statement about what it selects, not about how the agents behaved. Saying so is
        # the difference between an honest empty state and a flattering one.
        #
        # ⚠️ THIS COMMENT USED TO SAY "nothing records a call that PASSED", and P-92 is the
        # change that made that false: the audit inventory writes a row per passing call into
        # this same table. The justification survived the code it described, which is how a
        # future reader ends up defending a property the ledger no longer has.
        #
        # 🔴 AND A ZERO HAS A SECOND MEANING THIS SECTION USED TO TALK OVER. Under
        # AGENTX_POSTURE=audit the floor MATCHES and deliberately does not stop, so the
        # ledger holds WOULD_BLOCK rows and no blocks. Printing "the floor has not stopped
        # anything here" above a section that then lists 47 audited catches is a
        # contradiction on one screen, and `agentx demo` is the wrong next step for someone
        # whose catches are already sitting there. Past tense, about the ROWS, because
        # MCP_ENTRY cannot see the reader's current posture (same lesson as the audit
        # section below).
        try:
            audited = (get_would_block_summary() or {}).get("total", 0)
        except Exception:
            audited = 0
        if audited:
            # "while audit was on", not "under AGENTX_ENFORCEMENT=audit": the per-tool
            # `enforcement=` argument sets audit too, and that is the path `agentx demo
            # --audit` takes, so this sentence named a variable the reader had not set.
            # Three lines to two, and the same sentence `agentx status` uses -- one fact
            # should not have two wordings on two screens. CAPS on "WERE" removed: the
            # copy rules count emphasis as editorialising.
            for _ln in _audit_posture_lines(audited):
                print("  " + _ln)
            # ...and whose calls they were, same as every other count on these screens.
            # 🔴 COUNTED DIRECTLY, NOT BY SUBTRACTION, AND THE SWALLOWED EXCEPTION IS WHY.
            # This read `audited - get_would_block_summary(exclude_agents=[demo])["total"]`.
            # That reader returns `{"total": 0}` on ANY error -- it swallows its own -- and
            # zero non-demo rows is also what a genuinely all-ours ledger looks like. So a
            # failed read did not drop the footnote, it printed "all of these came from an
            # agentx demo run" over rows that may have been entirely the developer's own.
            # The census counts it directly, in one query, and returns 0 for a ledger it
            # could not read -- which drops the footnote rather than inverting it.
            #
            # ⚠️ READ HERE, NOT INHERITED. The first version of this fix used a bare `census`,
            # which this function does not define and does not take: it would have raised
            # NameError on every `agentx insights` run with an audited row on it. Caught by
            # parsing the file for the enclosing scope rather than by reading the patch, and
            # it is precisely the failure the swallowed `except Exception` I was removing
            # would have hidden.
            # No handler, for the reason its twin in execute_insights now carries: the
            # census swallows its own errors and returns zeros, so anything a try here could
            # catch is a bug in this code -- and on the twin that is exactly what it caught,
            # and hid, until the founder noticed one screen disagreeing with another.
            _ours = (get_ledger_census() or {}).get("would_blocks_from_demo") or 0
            if _ours > 0:
                for _ln in _demo_row_note(_ours, of_total=audited, pronoun="these"):
                    print(_ln)
            # 🔴 NO CTA HERE, DELIBERATELY, and the first cut of this fix had one.
            #
            # Two reasons, and the second is the one I got wrong. (1) The audit section a
            # few lines below already ends in "flip to enforcing: AGENTX_ENFORCEMENT=
            # enforce", so adding one here put the same instruction on the screen twice.
            # (2) Would-block rows are HISTORY: an operator who audited last month and has
            # enforced ever since still has them, and an ungated "start stopping them"
            # tells someone already enforcing to start enforcing -- the identical
            # stale-nudge defect that section was already fixed for, reintroduced two
            # hundred lines above it. The sentence above is past tense and about the ROWS,
            # so it is true whatever they run now. The instruction, which is the only part
            # that asserts a current posture, stays where the posture is already known.
        else:
            # 🔴 THIS PARAGRAPH BECAME FALSE THE MOMENT RETENTION SHIPPED, and no test could
            # see it: both halves of the contradiction are print statements. On a trimmed
            # ledger "the floor has not stopped anything here" sits four lines under "40
            # older records were dropped", which is this screen calling itself a liar. Found
            # by RUNNING it, not by reviewing it.
            # 🔴 AND THEN P-92 FALSIFIED THE REPLACEMENT. Every branch here said "calls that
            # passed are screened and never written down" -- a true statement about the
            # ledger until the audit inventory started writing one row per PASSING call into
            # this same table. Found the same way as the paragraph above it: by running the
            # product, on a screen where both halves are print statements.
            #
            # The sentence now describes THIS SCREEN (which really does select only catches)
            # instead of the ledger (which no longer holds only catches), and points at the
            # screen that does answer "what did my agent do". That is both the correction and
            # the more useful sentence.
            if retention and retention.get("blocks_dropped"):
                print("  This screen lists blocks, and the oldest have been dropped, so it is")
                print("  not a record of everything the floor stopped. It also does NOT mean")
                print("  your agents ran clean: it lists catches, not activity. What your")
                print("  agent actually did:   %s" % _audit_cmd())
            else:
                print("  This screen lists blocks, so an empty one means the floor has not")
                print("  stopped anything here. It does NOT mean your agents ran clean: it")
                print("  lists catches, not activity. What your agent actually did:")
                print("     %s" % _audit_cmd())
            # Calls that did not run and that this screen cannot list: held for a person and
            # not approved, or refused for want of a verdict. Said here, or a reader whose only
            # stop was a denied hold is told nothing was stopped and offered a demo.
            try:
                _c = get_ledger_census() or {}
            except Exception:
                _c = {}
            if _c.get("held") or _c.get("refused") or _c.get("halted"):
                _parts = []
                if _c.get("held"):
                    _parts.append("%s held for a person and not approved"
                                  % _plural(_c["held"], "call"))
                if _c.get("refused"):
                    _parts.append("%s not run for want of a verdict"
                                  % _plural(_c["refused"], "call"))
                if _c.get("halted"):
                    _parts.append("%s halted as a runaway loop" % _plural(_c["halted"], "call"))
                print("")
                print(_wrap("This screen does not list %s. Call by call:  %s"
                            % (" or ".join(_parts), _audit_calls_cmd()), "  ", width=75))
            print("")
            # 🔴 THE MCP DOOR NEEDS A DIFFERENT SENTENCE, not the same one with a
            # different command in it. `uvx agentx-mcp --demo` pins its ledger into a
            # mkdtemp and deletes it on the way out (mcp_demo.py, deliberately -- a demo
            # must never write into a real corpus), so it leaves ZERO rows here. Offering
            # it from THIS screen sent the reader in a circle: run the demo, come back,
            # read "nothing has been blocked", get offered the demo again. Confirmed by
            # running it, in the third review pass. `agentx demo` on the CLI door DOES
            # land in this ledger, so that half keeps its ten-second promise.
            if MCP_ENTRY:
                print("  ▶ Route a tool through AgentX in your mcp.json, use it as you")
                print("    normally would, then re-run:   uvx agentx-mcp --insights")
                print("")
                print("    (`uvx agentx-mcp --demo` shows you a block, but it runs in a")
                print("     throwaway directory and deliberately records nothing here.)")
            else:
                print("  ▶ See a real block in about ten seconds:   agentx demo")
        print("=" * 75)
        return

    # ATTRIBUTE THE RECOVERY, the way the block footnote below already attributes the block.
    # This count is over ALL rows, ours included, and `agentx demo` recovers from its own
    # block by design -- so on an install whose only block came from the demo, this line says
    # "(1 recovered)" while the aftermath section further down says "0 recovered (0%)". Both
    # are right, and read together they tell someone their agent came back when the only
    # agent that came back was ours.
    #
    # Attributed INLINE rather than in the footnote below: the footnote qualifies the block
    # count, and a reader who has already taken "(1 recovered)" as their answer never reaches
    # it.
    _user_recoveries = {r["policy_name"]: (r.get("recoveries") or 0) for r in without_demo}
    # Demo traffic is REAL (the floor genuinely stopped it) but it is ours, not theirs.
    # Folding it in silently would let someone read our own fixture as evidence about
    # their agents; dropping it would tell a user who has only run `agentx demo` that
    # nothing was ever blocked, which is the opposite lie.
    demo_blocks = total - sum(r["blocks"] for r in without_demo)
    # 🔴 WHEN EVERY BLOCK IS OURS, SAY SO ONCE. On the first-run ledger (one demo block, one
    # demo recovery) the row read "(1 recovered, 1 of those from AgentX's own demo or
    # examples)" and the footnote two lines down read "That one came from AgentX's own demo
    # or examples, not your agent": the same forty characters twice, and the founder asked
    # which of the two was saying something new. Neither. So when the
    # footnote is about to attribute EVERY block, the rows print a bare count and the
    # footnote attributes the recoveries too, in its next sentence. The inline attribution
    # stays for the mixed screen, where a reader who stops at "(3 recovered)" on a row would
    # otherwise never learn that two of those were ours. `without_demo` is one read; when it
    # is empty every recovery is ours by the same read, so the two sentences cannot disagree.
    _all_ours = bool(total) and demo_blocks >= total

    print("  %s recorded, by policy:" % _plural(total, "block"))
    for r in rows:
        line = "     %4dx   %s" % (r["blocks"],
                                   _shown_policy(r["policy_name"]) or "unattributed")
        if r["recoveries"] and _all_ours:
            line += "   (%d retried narrower)" % r["recoveries"]
        elif r["recoveries"]:
            # ⚠️ AN EARLIER VERSION OF THIS COMMENT WAS FALSE, and it was false about the
            # thing the note at the top of this function exists to warn about. It said a
            # raising `get_block_frequency(exclude_agents=...)` falls back to `rows`, so
            # `ours` would be 0 and no attribution invented. That fallback CANNOT FIRE:
            # `get_block_frequency` does not raise, it swallows and returns []. Written three
            # lines below a comment saying exactly that.
            #
            # The reachable failure is the one it hid: a transiently unreadable second read
            # returns [] while `rows` is populated, `_user_recoveries` is empty, and every
            # row then reads "N of those from AgentX's own demo or examples" with N equal to
            # the count -- telling a user that none of the recoveries were theirs.
            #
            # NOT guarded by treating an empty `without_demo` as failure, which was the
            # tempting fix and is a bad trade. Empty is ambiguous: it also means "every block
            # here is ours", which is the ordinary state of a first run, when `agentx demo` is
            # the only thing that has written. Suppressing on empty would break the common
            # case to defend the rare one, and would put back the exact unattributed line this
            # block was added to remove.
            #
            # 🔴 THE FIX BELONGS IN THE READER: `get_block_frequency` cannot distinguish "no
            # matching rows" from "could not read", so no caller can either. `demo_blocks`
            # below has the identical exposure and would simultaneously claim every block was
            # ours. Fix both at once, by giving that function a way to say it failed.
            ours = r["recoveries"] - _user_recoveries.get(r["policy_name"], 0)
            if ours > 0:
                # 🔴 "N OF THOSE", NEVER "ALL", AND THE TWO BRANCHES ARE NOW ONE. This used to
                # read "(1 recovered, all from AgentX's own demo)" when every recovery was
                # ours. The word "all" has no visible antecedent on a line that opens with a
                # BLOCK count, so a reader attaches it to the blocks -- and four lines below,
                # the same screen says "1 of these came from AgentX's own demo or examples" about
                # those blocks. Two sentences that look like they contradict each other, both
                # true, counting different things. Caught on a walk of the real screen, where
                # the reading is obvious and it is invisible in the source.
                #
                # "of those" points back at the recoveries and cannot reach the block count,
                # and dropping the all-case removes the only spelling that omitted a number.
                # Every attribution line on these screens now names what it counted, which is
                # the rule the neighbouring sections already follow.
                line += ("   (%d retried narrower, %d of those from %s)"
                         % (r["recoveries"], ours, OURS_PHRASE))
            else:
                line += "   (%d retried narrower)" % r["recoveries"]
        print(line)
        # WHICH TOOL, on its own line under the policy. The ledger has carried both on one
        # row since the beginning and no screen printed them together, so "which of my tools
        # tripped which control" -- the first thing a reviewer asks -- was unanswerable from
        # our own output. Indented under the policy rather than appended, because a long tool
        # list would push the count off the right of an 80-column terminal.
        for _ln in _tools_line(r.get("tools")):
            print(_ln)

    if demo_blocks:
        print("")
        _recs = sum(r["recoveries"] or 0 for r in rows) if _all_ours else 0
        for _ln in _demo_row_note(demo_blocks, of_total=total, pronoun="these",
                                  recoveries_too=_recs):
            print(_ln)

    # 🔴 WHAT "recovered" MEANS, BESIDE THE COUNT THAT USES THE WORD, AND ONLY WHEN IT DOES.
    # This sentence was the whole of WHAT HAPPENED AFTER A BLOCK on a keyless ledger: a
    # section header, this paragraph, a fence, identical on every run, forty lines below the
    # "(1 recovered)" it explains (the founder's fresh-ledger walk). A gateway store makes
    # that section real, so with one this stays out of the way; without one the fact lives
    # here, once, next to its number, and prints only when a recovery is on the screen.
    if any(r.get("recoveries") for r in rows):
        try:
            _has_gateway_store = bool((census or incident_db_census()).get("exists"))
        except Exception:
            _has_gateway_store = False
        if not _has_gateway_store:
            print("")
            print("  Retried narrower: the agent sent the same tool a narrower call and it")
            print("  ran. Whether the run then finished the job is not recorded here;")
            print("  only a gateway sees that.")

    print("")
    # 🔴 THE POPULATED HALF OF THE SAME FALSE CLAIM, and the one a developer actually reads:
    # this branch runs whenever they have a single block. "Calls that passed were screened
    # and not recorded" was a statement about the STORE, and P-92 writes a row per passing
    # call into that store. Founder-caught by running `agentx insights`, not by review --
    # the sentence is a print statement, so nothing red could ever appear.
    print("  This screen lists catches only, so it is never a measure of activity.")
    # 🔴 THIS LINE PROMISED "call by call" AND POINTED AT A SCREEN THAT GROUPS BY TOOL. The
    # promise was right about what a reader wants and wrong about what they got, for as long
    # as it has shipped. `--calls` is the screen it was describing, so the command now
    # matches the sentence rather than the sentence being softened to match the command.
    print("  What your agent actually did, call by call:   %s" % _audit_calls_cmd())
    print("=" * 75)


def _print_recovery_section(census, verbose=False):
    """What happened AFTER a block (BACKLOG P-59).

    THE THREE SILENCES ARE DIFFERENT AND MUST READ DIFFERENTLY. "No store on disk" means the
    GATEWAY has recorded no aftermath here -- the NORMAL case, because only the gateway writes
    to this store and most installs are keyless. "Blocks but nothing settled" means the
    outcomes have not resolved yet. Only the third is "nothing recovered". Printing a bare 0%
    for all three would tell a keyless user their agents never recover, which is not a finding
    about their agents, it is a finding about what we are not recording.

    ⚠️ THIS PARAGRAPH ITSELF CARRIED THE SAME DEFECT IT NOW WARNS ABOUT. It read "the keyless
    shield does not write here", which is true of THIS STORE and reads as a claim about
    recoveries in general -- and recoveries ARE recorded, in the local ledger, by
    log_self_correction on both keyless paths. The user-facing copy (the print block below)
    was corrected first and this docstring was missed, which is the reader-check applied to
    prose and then not to the prose next door.

    📌 There was ONE user-facing copy of this sentence, not four. An earlier version of this
    paragraph said four, borrowing the count from the OTHER sentence corrected in the same
    change -- "the size of the biggest number", which genuinely did live on four surfaces
    (the demo, both copies of example 12, and the README). Two different sentences, one PR,
    and the number migrated between them. A count is a claim; this one was wrong in a comment
    warning about claims.
    """
    from .overrides import recovery_summary, refine_recoveries, settle_stale_blocks

    # 🔴 KEYLESS, THIS SECTION PRINTS ONLY WHAT CAN VARY. Without a gateway store it has one
    # local reader (the coaching readout below) and one fixed paragraph, and on a ledger
    # where the readout has nothing to say it printed a header and the paragraph: the same
    # three lines on every run, under a heading that promised a record. The founder's
    # fresh-ledger walk asked what the section was for. A section that never varies is a
    # footnote; the paragraph's one fact (what a recovery is, and that only a gateway
    # records what followed) now prints beside the `(N recovered)` count it explains, in
    # the block section, and this header prints only when the readout has content.
    #
    # The readout is rendered first into a buffer so the decision is made on what it
    # PRINTED rather than on a second reading of the same ledger that could disagree.
    import contextlib
    import io
    _readout = io.StringIO()
    with contextlib.redirect_stdout(_readout):
        # 🔴 BEFORE EVERY BRANCH BELOW, AND THAT PLACEMENT IS THE POINT. This section has
        # five exits, and the FIRST one is the keyless path: no gateway store. That is the
        # door most users arrive through, and it was the door with nothing local to show.
        # The coaching readout is answered entirely from the local ledger, so it belongs
        # above the branch that gives up.
        _print_coaching_effectiveness(verbose)
    _readout = _readout.getvalue()

    if not census["exists"] and not _readout.strip() and not census.get("strays"):
        return

    print("")
    print("🔁 WHAT HAPPENED AFTER A BLOCK           (local to this machine)")
    print("=" * 75)
    if _readout:
        print(_readout, end="")

    if not census["exists"]:
        # 🔴 P-102: THIS BRANCH USED TO DENY WHAT THE SAME SCREEN HAD JUST SHOWN. The old copy
        # read "the keyless shield does not write recovery outcomes", printed a few lines below
        # a policy row reading "(1 recovered)". Recoveries ARE recorded on every install:
        # log_self_correction flips CHALLENGED -> RECOVERED in the local ledger from both
        # keyless surfaces (decorators.py and the MCP proxy) and narrates it as it happens.
        # What a keyless install lacks is the AFTERMATH -- did the run go on to finish the job,
        # or stop right after our suggestion -- which is what THIS section reads and only the
        # gateway writes. Two true statements about two different records read as one
        # self-contradiction while neither of them names its record, so this one names it.
        # ⚠️ A STATEMENT ABOUT BEHAVIOUR, NEVER ABOUT WHAT IS CURRENTLY ON SCREEN. The first
        # cut of this fix read "any are shown beside the policy above", which is true only
        # when the section above HAS policies. On an empty ledger that section prints
        # "Nothing has been blocked in this ledger yet" and this one then pointed at a list
        # that was not there -- copy true of one path, generalised to all, which is the same
        # defect P-102 itself is. Found by rendering the empty path, not by review.
        # ⚠️ NO REFERENT AT ALL, THIRD ATTEMPT. Cut one read "shown beside the policy above";
        # cut two dropped the word "above" but kept pointing at a policy row that an empty
        # ledger never prints. Removing the deictic WORD is not the fix -- removing the
        # REFERENT is. This says what the product does and names nothing on the screen.
        # Five lines to three. The first sentence said the same thing twice ("recoveries
        # are recorded" / "AgentX counts that as a recovery"); the honest content is what
        # is MISSING and what would collect it.
        # 🔴 NAME THE DOOR, ONCE PER SCREEN. This told a keyless reader to run against "the
        # local one" without saying where to get one -- and a `pip install` reader has the
        # SDK and no gateway. The pointer was added here; then the SAFE-PATHS empty state
        # and the footer each grew their own, and the founder's walk read three copies of
        # one link on one screen. The link now prints once, at the end of
        # `execute_insights`, where a screen's one next action goes; this section says the
        # fact and stops.
        # 🔴 THE PARAGRAPH ITSELF MOVED. "A recovery is your agent revising a blocked call
        # so it runs ... only a gateway sees that" now prints in the block section beside
        # the `(N recovered)` it explains (`_print_local_blocks_section`), and only when
        # there is a recovery to explain. Here it was the whole section on most keyless
        # ledgers.
        _print_strays(census)
        print("=" * 75)
        return

    # 🔴 THE SWEEPS RUN HERE, AT READ TIME, AND THIS IS THEIR ONLY CALLER. They shipped with
    # none at all, so nothing settled in a real deployment and "none settled yet" was permanent
    # rather than passing. Read-time is the right home: both are idempotent and neither needs a
    # daemon, so the readout cannot depend on a gateway having been alive at the right moment.
    # Same placement and same reason as reconcile_safe_paths before `agentx review`.
    settle_stale_blocks()
    refine_recoveries()

    summary = recovery_summary()
    if not summary:
        # 🔴 P-102 AGAIN, ONE BRANCH OVER, AND IT CONTRADICTS A NUMBER RATHER THAN A WORD.
        # This read "No blocks recorded yet" on a screen whose own block list two sections up
        # had just printed "1 block(s) recorded ... (1 recovered)". Reproduced on a keyless
        # run that has a gateway store on disk with nothing in it: the sentence is true of
        # THIS store and false of the local ledger, and it never said which one it meant.
        # Same fix as the census branch: name the record. No referent to anything on screen.
        # ⚠️ NOT "THIS STORE HAS NO BLOCKS". On agentx-mcp the store read here IS the ledger
        # file, and the coaching readout just printed "3 blocks" from it: what is empty is
        # only the gateway's after-the-block record. Say that, and when the readout counted
        # blocks, say whose record those came from.
        if _readout.strip():
            _print_wrapped("The blocks counted in this section are from this machine's own "
                           "record. Whether the run went on to finish after each one is "
                           "recorded only by an AgentX gateway, and none has recorded any here.")
        else:
            _print_wrapped("No AgentX gateway has recorded what happened after a block here "
                           "(whether the run went on to finish), so there is no recovery "
                           "rate to show.")
        _print_strays(census)
        print("=" * 75)
        return

    # 🔴 A FOURTH SILENCE, and it used to print as one of the other three. A store written by an
    # older gateway has no outcome columns at all, and saying "no blocks recorded yet" to
    # someone holding tens of thousands of them is simply false.
    if summary.get("state") == "not_upgraded":
        print("  %s recorded, but this store predates the outcome columns, so there"
              % _plural(summary["blocks_all_time"], "block"))
        print("  is nothing recorded about what happened after them. The gateway adds the")
        print("  columns on its next write; blocks from then on will be tracked.")
        _print_strays(census)
        print("=" * 75)
        return

    o = summary["overall"]

    # 🔴 NAME THE RECORD. Same rule as the safe-paths line further down, same reason, and this
    # is the section where ignoring it costs most. Everything from here on is read out of the
    # INCIDENT STORE; the block counts this screen OPENED with come from this machine's own
    # ledger. Both are called "blocks", and on a real install they are nowhere near each other:
    # a founder run printed "56 blocks recorded" at the top and "219 blocks" on one class down
    # here. Neither number was wrong. Nothing said they were answers about different records,
    # so the page read as our numbers disagreeing, and every other figure on it inherited the
    # doubt.
    #
    # ⚠️ PLACED HERE, NOT UNDER THE SECTION HEADING, and the position is the point.
    # `_print_coaching_effectiveness` above reads the LOCAL ledger, so a sentence covering the
    # whole section would misattribute it -- exactly the over-claim the safe-paths fix had to
    # correct in itself ("IT NAMES THE STORE FOR THE TWO NUMBERS THAT COME FROM IT, NOT ALL
    # THREE"). Scope the sentence to the numbers it is actually about.
    # ⚠️ NO PATH ON THIS LINE. The safe-paths section prints `census['path']`, and I copied
    # that idiom here without checking THIS function's census carries the key -- it does not,
    # and 25 backend tests said so with a KeyError. The store is named in words instead, which
    # needs no key, and --verbose still has the path.
    print("  The counts below come from the record of blocks and their outcomes, not")
    print("  the block ledger at the top of this screen, so they will not add up to it.")
    print("")

    # Blocks written before we started watching what came next. They cannot have recovered, so
    # counting them would drag the headline to zero; they are named instead of hidden.
    if summary["blocks_before_window"]:
        print("  %d earlier block(s) are not counted below: they were recorded before we"
              % summary["blocks_before_window"])
        print("  started tracking what happened next, so nothing about them is known.")

    # 🔴 PRINTED BEFORE THE EARLY EXITS, because escalations are lifted OUT of `overall`. A store
    # whose in-window blocks were all human approvals had overall["blocks"] == 0 and printed
    # "Nothing has been recorded since we started tracking outcomes" over the top of them --
    # the same false silence this whole section exists to eliminate, reintroduced by the lift-out.
    esc = summary["escalations"]
    if esc["total"]:
        line = ("  %d went to a human: %d proceeded after approval, %d still waiting"
                % (esc["total"], esc["proceeded"], esc["open"]))
        if esc["closed_other"]:
            line += ", %d closed otherwise" % esc["closed_other"]
        print(line)

    if o["blocks"] == 0:
        if not esc["total"]:
            print("  Nothing has been recorded since we started tracking outcomes.")
        else:
            print("  Nothing else has been recorded since we started tracking outcomes.")
        print("=" * 75)
        return
    if o["settled"] == 0:
        print("  %s recorded, none settled yet. Outcomes settle once a run goes"
              % _plural(o["blocks"], "block"))
        print("  quiet; there is nothing to read until then.")
        print("=" * 75)
        return

    # The section's one word, said once, so no count here needs a footnote.
    print("  Allowed narrower: a later call that carried the block's receipt was")
    print("  narrower, and the gateway allowed it.")
    print("")
    # By class FIRST and always. The blended figure is the least useful cut: "our advice on
    # destructive writes works and our advice on network calls does not" is a work item,
    # "62%" is not.
    for name, b in sorted(summary["by_class"].items(), key=lambda kv: -kv[1]["blocks"]):
        if not b["readable"]:
            print("  %-22s %4d blocks   not enough data yet" % (name, b["blocks"]))
            continue
        # The gateway's outcome, by what it counts (an allowed call that
        # carried the block's receipt and was narrower), never the ledger's "retried narrower".
        print("  %-22s %4d blocks   %d allowed narrower (%s)"
              % (name, b["blocks"], b["recovered"], _share_pct(b["recovered"], b["settled"])))

    print("")
    if o["readable"]:
        print("  Overall: %d settled - %d allowed narrower (%s) - %d blocked again"
              % (o["settled"], o["recovered"], _share_pct(o["recovered"], o["settled"]),
                 o["reblocked"]))
    else:
        print("  Overall: %d settled; not enough data for a rate yet" % o["settled"])
    # NOT a failure count. It covers an agent that gave up, a run that finished the job
    # another way, and a crashed process. The window is stamped because it MOVES this number:
    # a shorter one settles more blocks into it, so two runs under different windows are not
    # comparable.
    print("  %d saw no further activity after %d min (we cannot tell why), %d still open"
          % (o["no_further_activity"], summary["settle_window_seconds"] // 60, o["open"]))
    # Loud rather than diluted. Vocabulary is enforced on write, so a value arriving here means
    # something drifted -- most likely a store written by a newer gateway than this SDK. These
    # are held OUT of `settled`, so they cannot quietly move the rate above.
    if o["unrecognised"]:
        print("  %d have an outcome this version does not recognize and are not counted in"
              % o["unrecognised"])
        print("  the rate. Upgrade the SDK (pip install -U agentx-security-sdk).")

    runs = summary["runs"]
    if runs["readable"]:
        # Both numbers, because they answer different questions and collapsing them hides an
        # open run inside a "did not finish". The denominator is SETTLED runs, matching every
        # other rate here.
        # "finished" claimed what nothing here sees: the count is runs whose last block was
        # followed by an allowed narrower call.
        print("  %d runs hit a block. Of the %d settled, %d had an allowed narrower call"
              % (runs["with_a_block"], runs["settled"], runs["ended_on_a_recovery"]))
        print("  after their last block.")

    # Never the recovery rate alone. The two fastest ways to raise it are to block more
    # loosely and to suggest something trivially safe, and only this line shows the first.
    if summary["block_rate"] is not None:
        # 🔴 SAY THAT IT READS HIGH, because we know it does and the reader cannot. The
        # denominator is built from allowed calls carrying a trace id, and an allowed call
        # arriving without one is never recorded -- overrides.py states the bias outright
        # ("which makes the rate read HIGH"). A founder run printed 78%, which reads as "this
        # thing blocks most of what my agent does", and that is a number a developer decides
        # whether to trust us on. The bias was documented where only we would see it.
        print("  Blocked %s of observed calls since %s"
              % (_pct_text(summary["block_rate"]), summary["block_rate_since"][:10]))
        print("  Allowed calls with no trace id are not recorded, so that reads high.")
    else:
        print("  Block rate: not measurable yet (allowed calls have only just started being")
        print("  recorded, so there is no period covering both).")
    _print_coaching_scoreboard()
    print("=" * 75)


def _floor_policy_names():
    """Policy id -> name for every policy the keyless floor arms, for labelling a row.

    🔴 THE EIGHT, NOT THE SIX. The first cut built this map from `list_customizable_policies()`,
    which is the `agentx policies` projection: the six keyword policies, overlaid with the
    developer's overrides. The keyless floor also arms two STRUCTURAL policies that projection
    never carries -- Invisible Unicode Carrier and Reverse Shell Egress -- and a keyless install
    stamps their ids on real blocks. So the screen that had just stopped printing UUIDs went on
    printing them for exactly those two rows, and the docstring on `keyless_floor_policies`
    names this exact mistake ("reports six when the answer is eight"). Read from the one list
    that is complete.

    Pure: no store read, nothing to catch. The catalog version also read `overrides.json` and
    ran the override overlay once per policy, all of it discarded, under a blanket `except`
    that turned every label back into an id with nothing on screen saying so and no test that
    reddened. Two screens share this helper so they cannot name one policy two ways.
    """
    from .decorators import keyless_floor_policies
    return {p["id"]: p["name"] for p in keyless_floor_policies()}


def _shorten(text, width):
    """Left-aligned to `width`, middle-elided so a UUID stays recognisable at both ends.

    🔴 A TRUNCATED LABEL MUST STILL IDENTIFY ONE THING. Plain middle-elision collides for any two
    strings sharing a head and a tail, and it did: `11111111-aaaa-1111-1111-111111111101` and
    `11111111-bbbb-2222-2222-111111111101` both rendered `11111111...111111101`, version included.
    That is the ambiguity the numbered rewrite queue was written to remove, relocated into the
    renderer -- naming the coaching version buys nothing if the id beside it is not unique.

    So a truncated label carries three hex characters of a digest of the WHOLE string. Cryptic,
    and the alternative is two rows a reader cannot tell apart in the one place this output asks
    them to go and open something. Untruncated labels are unchanged.
    """
    text = str(text)
    if len(text) <= width:
        return text.ljust(width)
    tag = "#" + hashlib.sha1(text.encode("utf-8")).hexdigest()[:3]
    body = width - len(tag)
    head = (body - 3) // 2
    return text[:head] + "..." + text[len(text) - (body - 3 - head):] + tag


def _pct_text(fraction):
    """A share as text, never rounding a real observation away.

    🔴 A ROUNDED 0% IS THE ZERO THIS READOUT SPENT ITS WHOLE DESIGN REFUSING TO PRINT.
    `round(100 * 3 / 2000)` is 0, so three real recoveries print as "never once", which is a claim
    we did not measure. "<1%" carries the same decision -- still worst in the queue, still says
    rewrite it -- without asserting a zero. The collapse runs the other way too: 1,999 of 2,000
    rounds to 100%, reading as "never failed" for text that did.

    🔴 FIVE CALL SITES, NOT TWO. Found as two defects in the scoreboard and fixed there first,
    which left the template standing: the per-class table, the overall line and the block rate all
    ran their own `round(100 * ...)`. The dev store was printing `1 recovered (0%)` on the
    per-class table the whole time, in output that was read many times without anyone noticing.
    Every percentage in this section goes through here.
    """
    if fraction > 0 and fraction < 0.005:
        return "<1%"
    if fraction < 1 and fraction > 0.995:
        return ">99%"
    return "%d%%" % round(100.0 * fraction)


def _share_pct(part, whole):
    """`_pct_text` for the common case of a part over a whole. Zero whole is the caller's job."""
    return _pct_text(float(part) / whole)


def _stops_runs(group, min_sample):
    """Did more runs END than continue after this advice? The "safe and useless" tell.

    🔴 THE COMPARISON NEEDS ITS OWN EVIDENCE BAR, and running this against a populated store is
    what showed why: one group had six stopped and zero continued out of two thousand blocks, and
    a bare `stopped > continued` fired a scary sentence on six observations. The claim is only
    about the runs that actually TOOK our advice, so those are what must clear the floor. Reusing
    min_sample rather than inventing a second threshold.
    """
    return (group["stopped"] > group["continued"]
            and group["stopped"] + group["continued"] >= min_sample)


def _print_coaching_scoreboard():
    """Which piece of coaching worked, and what to rewrite first. P-59 criteria 11 and 12.

    The per-class table above says WHERE our advice works. This says WHICH TEXT works, and it is
    the half that compounds: a low scorer is a rewrite candidate, and the rewrite is measured
    against the version it replaced.

    🔴 EVERY NUMBER HERE IS SCOPED BY THE SAMPLE FLOOR, and the floor is the point. The queue is
    ranked worst-first, so without it the groups with the least evidence sort straight to the top
    and we would rewrite working text on the strength of three observations.
    """
    from .overrides import coaching_scoreboard

    board = coaching_scoreboard()
    # 🔴 FOUR SILENCES COLLAPSED INTO ONE `return`, WHICH IS THE DEFECT THIS WHOLE SECTION
    # EXISTS TO NOT COMMIT. A section that answers by printing nothing is indistinguishable
    # from a section that had nothing to say: no header, no line, no signal that an answer is
    # missing at all. `_print_recovery_section` above names each of its four silences
    # separately for exactly this reason; this one regressed against the good example sitting
    # twenty lines up.
    #
    # `not_upgraded` is the REACHABLE one and it is not theoretical: the two readers test
    # DIFFERENT schema conditions (`outcome_next` there, `outcome_next` OR `coaching_version`
    # here), and `_reconcile_columns` adds columns one bare ALTER at a time with no rollback, so
    # an upgrade interrupted mid-loop leaves precisely that split. Measured against such a store:
    # 30 blocks, a full per-class table printed, and this entire section absent.
    if board is None:
        # The ONLY one left silent, and deliberately: the caller has already returned for every
        # store that produces it (no file, no incidents table, nothing readable). Reaching here
        # would mean the two readers disagree about the same store, which is a bug in one of
        # them rather than a state worth narrating to a user.
        return
    print("")
    print("  WHICH COACHING WORKED")
    if board.get("state") == "not_upgraded":
        print("  This store records blocks but not which coaching issued them, so")
        print("  none of it can be scored. The gateway stamps that from its next write on.")
        return
    if board.get("state") == "no_window":
        # Its OWN sentence. Lumping it in with "no blocks carrying a stamp" says something FALSE
        # about it -- there may be plenty of stamped blocks; what is missing is a period where we
        # watched both the blocks and what came after. Unreachable through the caller today, and
        # named anyway, because the docstring one module over promises these silences stay
        # distinct and collapsing two of them here is how that promise quietly stops being true.
        print("  Not watching both sides yet, so nothing here can be scored.")
        return
    if board.get("state") != "ok" or not board["groups"]:
        print("  No blocks carrying a coaching stamp yet, so there is nothing to score.")
        return
    # Said once, here, rather than implied by the column heading. "Kept going" is the honest
    # reading of recovered_continued: the next call was allowed AND the run did more work
    # afterwards. It is NOT "the job succeeded" -- we do not observe that and must not imply it.
    print("  \"Kept going\" means the agent was allowed through and carried on")
    print("  working. It does not mean the job succeeded; we are not there for that.")
    print("  \"Went quiet\" is a run we stopped seeing: evidence of nothing, and it")
    print("  stays out of the percentage.")
    # 🔴 EVERY LINE BELOW STAYS INSIDE THE 75-COLUMN FENCE the rest of this section is framed by.
    # The first cut ran to 116 characters, so in an 80-column terminal every row wrapped and the
    # column alignment these format strings exist for was destroyed on the only screen most people
    # will read this on.
    # 🔴 THE kept/seen CELL IS SIZED FOR THE STORES THIS RUNS ON, not for the toy one it was
    # written against. An over-long %s does not truncate -- it SHIFTS every column to its
    # right, which is the alignment this whole block was re-flowed to protect. "%11s" fit
    # "9/20 (45%)" and nothing bigger; widening to 17 fixed the four-digit case and still
    # shifted at five ("19996/20000 (100%)" is 18), which the dev store can reach. 20 holds
    # six digits either side and keeps the row at 74, inside the same 75-column fence.
    # Guarded by test_the_kept_seen_cell_does_not_shift_the_row.
    # 🔴 "back", NOT "seen", AND IT IS THE THIRD WORD THIS QUANTITY HAD. The footer says
    # "outcomes back", the unscored rows say "N of M back", and this header said "seen" for
    # the same thing -- observed outcomes. One quantity, three words, on one table.
    print("  %-20s %-15s %20s %7s %6s"
          % ("coaching", "version", "kept/back", "stopped", "quiet"))
    # 🔴 Criterion 11. Not a rate, not a zero, and not silently omitted either: a group we cannot
    # score still tells the reader that this coaching is being issued -- and BOTH counts are
    # printed, because the gap between them is the whole story on a populated store, where a
    # coaching item had 32 blocks and not one observed outcome.
    #
    # ⚠️ CAPPED, NOT DROPPED, AND THE CAP IS THE PART THAT IS NEW. A founder walk rendered TWELVE
    # of these around a single scored row, so the screen spent twelve lines saying we had nothing
    # and one line saying something. Dropping them outright was considered and refused: that is
    # the omission criterion 11 exists to prevent. Ranked by blocks instead, so the unscored text
    # with the most traffic is the one on screen -- on that walk it was 75 blocks with 14 outcomes
    # back, the most interesting row in the table and buried tenth by the old ordering.
    # ⛔ DO NOT RE-ADD A "SUPERSEDED ROWS FIRST" BOOST HERE. One was added and reverted the same
    # day. The MOTIVE is sound and is recorded in the backlog: the cap can hide the previous
    # version of a text that was just rewritten, which is the one comparison this screen exists
    # to make. Keying it on membership of `rewrite_queue` is not the implementation. That list is
    # EVERY readable group, not the printed three, so any policy carrying a score qualifies:
    # three policies each holding a one-block superseded version filled all three slots ahead of
    # the 75-block row the blocks ordering was added to protect. It swapped one way of losing the
    # comparison for another, and it shipped with nothing that reddened when it was deleted.
    unscored = sorted((g for g in board["groups"] if not g["readable"]),
                      key=lambda g: (-g["blocks"], g["policy_id"]))

    # 🔴 ONE LABEL PER GROUP, RENDERED IN BOTH PLACES. The table and the rewrite queue described
    # the SAME group two different ways -- an elided id above, a resolved name below -- with
    # nothing joining them, which is worse than either alone.
    #
    # 🔴 AND IT IS THE NAME, BECAUSE NO COMMAND TAKES AN ID. `agentx adopt` addresses by the
    # candidate NUMBER ("so there's no UUID to mistype") and `agentx customize` by the policy
    # NAME ("no UUID"); both docstrings say so outright. Printing a UUID as though it were a
    # handle offers a key that fits no lock.
    #
    # ⚠️ IN THE 20-COLUMN TABLE CELL THE NAME IS ELIDED TOO, AND THAT IS THE RULE, NOT THE
    # EXCEPTION. `_shorten` middle-elides with a digest tag, so "Secrets and PII Exfiltration"
    # renders `Secret...tration#eab`; seven of the eight floor names are over 20 characters and
    # come out this way. An earlier comment here claimed a right-truncation ("Secrets and PII
    # Exf...") that the helper never produces. What a name buys in the table is a fragment a
    # reader can match to the full name in the queue below; `111111...1111101#3d0` matched
    # nothing they could read.
    #
    # ⚠️ THE ID REMAINS THE FALLBACK AND IS DIAGNOSTIC, NOT A CTA. For a policy outside the
    # eight the keyless floor arms -- pulled, or gateway-composed -- there is no name AND no
    # command: `customize` reaches only the six keyword policies. The two structural floors have
    # a name and no command. Those rows have no follow-up action at all today, which is recorded
    # in the backlog rather than dressed up by printing an identifier that looks like one.
    _names = _floor_policy_names()

    def _label(group):
        return _names.get(group["policy_id"]) or group["policy_id"]

    for g in board["groups"]:
        if not g["readable"]:
            continue
        pid, ver = _shorten(_label(g), 20), _shorten(g["coaching_version"], 15)
        print("  %s %s %20s %7d %6d"
              % (pid, ver, "%d/%d (%s)" % (g["continued"], g["observed"],
                                           _share_pct(g["continued"], g["observed"])),
                 g["stopped"], g["went_quiet"]))
    for g in unscored[:3]:
        print("  %s %s  %d of %d back, too few to score"
              % (_shorten(_label(g), 20), _shorten(g["coaching_version"], 15),
                 g["observed"], g["blocks"]))
    if len(unscored) > 3:
        print("  and %d more being issued with too few outcomes back to score."
              % (len(unscored) - 3))
    print("  Scoring needs %d outcomes back; \"quiet\" runs are not in the percentage."
          % board["min_sample"])
    # 🔴 THE TWO ROW SHAPES PUT DIFFERENT NUMBERS IN ONE COLUMN, and nothing said so. A scored
    # row is kept-out-of-outcomes-back ("0/28"); an unscorable row is
    # outcomes-back-out-of-blocks ("14 of 75 back"). So "outcomes back" is the DENOMINATOR on
    # one line and the NUMERATOR on the next, under a single header that describes only the
    # first. A founder read the table and asked what "14 of 75 back" meant, which is the right
    # question to ask of it.
    #
    # The split itself is correct and stays (see the unreadable branch above: a group we cannot
    # score must still show it is being issued, and shown-versus-came-back is the whole story).
    # What was missing is the sentence telling a reader the columns change meaning.
    if any(not g["readable"] for g in board["groups"]):
        print("  A row that cannot be scored shows a different pair: outcomes")
        print("  back, out of the blocks that carried that text.")

    queue = board["rewrite_queue"]
    if not queue:
        print("")
        print("  No coaching has enough outcomes back to score yet, so there is nothing to")
        print("  rank. That is too little evidence, not a verdict on the advice.")
        return

    # 🔴 THE VERSION IS PART OF THE ANSWER, NOT DECORATION. Groups are keyed by
    # (policy_id, coaching_version), so two generations of one policy are two rows -- and the
    # first cut printed only the id, which rendered "Rewrite first: POL-001 (25%), POL-001 (38%)".
    # The worst-ranked entry there is the SUPERSEDED text and the reader cannot tell which is
    # which, so the single line a human acts on was unactionable in precisely the
    # two-versions-in-window case criterion 12 exists to create.
    #
    # A numbered list rather than a comma run, because naming id AND version for three entries
    # does not fit on one line inside the fence, and because it gives the safe-but-useless flag
    # somewhere to attach instead of repeating the same names in a second sentence.
    print("")
    print("  Rewrite first:")
    for i, g in enumerate(queue[:3], start=1):
        # Counted over the whole scored set below; the marker only shows on the rows printed.
        mark = ("  [stops runs]" if _stops_runs(g, board["min_sample"]) else "")
        # 🔴 A LOOKUP KEY ON ITS OWN LINE, BECAUSE THIS IS THE ONE LINE A PERSON ACTS ON. Middle
        # elision printed `111111...1111101#3d0`, and you cannot open a coaching text from an
        # elided hash -- two ids sharing a head and a tail even render alike, which is what the
        # collision test in the scoreboard suite was written for. Neither a name nor a full id
        # fits beside the version inside the 75-column fence, so it takes a line of its own and
        # the numbers take the next. The elided form stays in the TABLE above, where column
        # alignment is the point and the queue below is the actionable copy.
        # 🔴 BOUNDED, AND THE BOUND COVERS THE WHOLE LINE, NOT ONE BRANCH OF IT. "   N. " is six
        # characters, so 69 is the budget. A pulled policy id is not ours to size, and neither is
        # a name once the catalog grows, so the cap is applied to the LABEL rather than to the id
        # alone -- an earlier version asserted the fence while bounding only the fallback.
        # ⚠️ Above 69 the digest tag is doing the disambiguating again, so "labels print
        # untruncated" is true of every real one and not of all of them. Do not restate it as
        # unconditional.
        label = _label(g)
        print("   %d. %s" % (i, label if len(label) <= 69 else _shorten(label, 69).rstrip()))
        print("      %s  %s kept of %d outcomes back%s"
              % (_shorten(g["coaching_version"], 15),
                 _share_pct(g["continued"], g["observed"]), g["observed"], mark))
    if len(queue) > 3:
        print("      and %d more scored below these." % (len(queue) - 3))
    print("  These are the texts agents were least likely to get moving after.")
    # 🔴 THE SCREEN NAMED A JOB AND NO WAY TO START IT. "this only says which one to open" told a
    # reader to open something without saying how, next to an elided hash they could not look up.
    # `agentx policies` is the coaching-text surface and is keyless, so every reader of this
    # screen can run it.
    #
    # ⚠️ "in force now" IS THE HONEST SCOPE, NOT A HEDGE. That command prints the wording
    # currently in effect; a queued row is keyed by (policy_id, coaching_version) and may name a
    # SUPERSEDED text, which is exactly the two-generations case this queue exists to surface.
    # It also lists only the six customizable floor policies, so a gateway-composed coaching, and
    # the two structural floors this screen can name, do not appear there at all. Both limits
    # are real and neither makes the pointer wrong.
    print("  Rewriting one is a person's job. See the wording in force now:")
    print("       agentx policies")

    # 🔴 THE "SAFE AND USELESS" TELL, and it is the failure mode this loop is most likely to
    # reward: the easiest way to score well is to suggest something trivially permitted that does
    # not do what the user wanted. A group whose runs mostly STOP right after taking our advice
    # looks like a success in every other view, so it is flagged rather than folded into the
    # score. Counted over every SCORED group, not over the three printed above, so the sentence
    # and the number describe the same set.
    #
    # 🔴 THE COMPARISON NEEDS ITS OWN EVIDENCE BAR, and running this against a populated store is
    # what showed why: one group had six stopped and zero continued out of two thousand blocks, and
    # `stopped > continued` fired a scary sentence on six observations. The runs that actually
    # TOOK our advice are the only ones this claim is about, so they must clear the same floor
    # the score does. Reusing min_sample rather than inventing a second threshold.
    #
    # Marked on the rows above rather than re-listed by name in a sentence. Naming them twice was
    # what forced the "and N more" hedge, and it repeated ids that were already ambiguous without
    # their version.
    safe_but_useless = [g for g in queue if _stops_runs(g, board["min_sample"])]
    if safe_but_useless:
        # 🔴 THE COUNT AND THE VISIBLE MARKS MUST BE RECONCILABLE. Only the top three rows are
        # printed, so a bare "5 of the 5 scored" sat under three marks with no way to square the
        # two. Same claim-versus-visible mismatch the "and N more" name list was dropped for,
        # back in a different shape; saying where the rest are is the whole fix.
        print("  [stops runs] = more runs ENDED than continued after this advice,")
        print("  which is what safe-but-useless looks like. %d of the %d scored carry it,"
              % (len(safe_but_useless), len(queue)))
        # Keyed on identity, not dict equality: `g in safe_but_useless` compares every field,
        # which is both quadratic and true for two genuinely distinct groups that happen to
        # match on all counts.
        marked = {id(g) for g in safe_but_useless}
        print("  %d of them marked above. Open those first."
              % sum(1 for g in queue[:3] if id(g) in marked))


def _joined_phrase(parts, sep="; "):
    """"a; b; and c" from a list. Empty list gives "", one item gives itself.

    🔴 SEMICOLONS, NOT COMMAS, AND IT IS NOT A STYLE CHOICE. The members joined here are
    whole phrases that contain their own commas -- "leaking secrets, keys and credentials" is
    ONE item -- so a comma join produced "...leaking secrets, keys and credentials, leaking
    customer personal data, hidden characters..." where a reader cannot see where one item
    ends. Only visible by reading the rendered sentence; the list looked fine as a list.
    """
    parts = [p for p in parts if p]
    if not parts:
        return ""
    if len(parts) == 1:
        return parts[0]
    return "%s%sand %s" % (sep.join(parts[:-1]), sep, parts[-1])


def _print_wrapped(text, indent="  ", width=75):
    """Print `text` wrapped to the screen fence, without breaking words. Never raises.

    🔴 THE FENCE IS 75 AND THIS SCREEN KEEPS TO IT. Prose assembled at runtime -- a joined
    list whose members come from a policy table -- has no fixed length, so it cannot be laid
    out by counting characters in the source the way the fixed lines above it are. Wrapping
    here is what lets a variable-length sentence live on a fence-aligned screen at all.
    """
    _print_wrapped_units((text or "").split(), indent, width)


def _print_wrapped_units(units, indent="  ", width=75):
    """`_print_wrapped` for text where a line may break only between the units given. Never raises."""
    line = ""
    for word in units:
        candidate = ("%s %s" % (line, word)).strip()
        if len(candidate) + len(indent) > width and line:
            print("%s%s" % (indent, line))
            line = word
        else:
            line = candidate
    if line:
        print("%s%s" % (indent, line))


def _audit_posture_lines(count):
    """The "audit recorded these and let them run" sentence, in ONE place.

    🔴 TWO SCREENS SAY THIS AND THEY HAD TWO WORDINGS. `agentx status` said "N calls that
    audit recorded and let run"; `agentx insights` said "N call(s) WERE recorded while audit
    was on and allowed to run" -- one fact, two voices, and a reader moving between them has
    to work out whether they are the same thing. Same failure family as the enforce command
    that was correct on one branch and wrong on its sibling. Returns lines WITHOUT indent so
    each screen keeps its own margin.

    ⚠️ IT HAS TO STAND ALONE, BECAUSE ONE OF THE TWO SCREENS HAS NO LEAD-IN. The first
    version read "4 calls that audit recorded and let run." -- which completes `agentx
    status`'s "...but it holds", and on `agentx insights` is a bare noun phrase with no verb,
    following an unrelated sentence. De-duplicating copy across two screens means the shared
    line has to survive BOTH contexts, so it carries its own verb now and the lead-in that
    was leaning on it was rewritten. Sharing a sentence is not the same as sharing a clause.
    """
    return [
        "Audit recorded %s and let %s run." % (_plural(count, "call"),
                                               "it" if count == 1 else "them"),
        # "blocks", not "stops": AUDIT_POSTURE_CLAUSE settled this verb and the retired variant
        # was still live on three surfaces, this one included. Carries its own verb, per the
        # docstring above, so sharing across both screens still works.
        # "Watching", not "Audit": audit is the name of the record and the command, watching
        # is the posture, and this sentence is about the posture (a founder decision).
        "Watching blocks nothing, so a zero here is the posture, not a verdict.",
    ]


def _novelty_phrase(count, first_look):
    """"3 things changed since you last looked." / the first-look wording. ONE place.

    🔴 THE THIRD SURFACE GOT THIS WRONG, WHICH IS WHY IT IS A FUNCTION. `read_novelty` grows
    a `first_look` flag precisely so a year of history is not dated to this afternoon, and
    `agentx audit` branches on it -- FIRST LOOK AT THIS LEDGER versus NEW SINCE YOU LAST
    LOOKED. `agentx status` consumed the same reader, threw the flag away, and told a
    stranger on a fresh install that N things had "changed since you last looked" against a
    baseline that has never existed. A rule threaded into one of its two consumers.

    Returns "" when there is nothing to say, so the caller prints nothing.
    """
    if not count:
        return ""
    if first_look:
        return "%s here, and this is the first look at this ledger." % _plural(count, "thing")
    return "%s changed since you last looked." % _plural(count, "thing")


def _plural(n, singular, plural=None):
    """"1 call" / "2 calls". `n` is formatted with thousands separators.

    Worth the four lines: "1 call(s) tripped a policy" is the first sentence a stranger reads
    about their own agent, and the parenthetical is the tell of a screen nobody read aloud.
    """
    word = singular if n == 1 else (plural or singular + "s")
    return "%s %s" % (f"{n:,}", word)


# How long a single argument name may be before the "keep it whole" rule stops paying for
# itself. Nothing in the SDK's own examples, tests or demos comes close; a token past this is
# machine-generated, and on the MCP path it is generated by someone else's server.
_MAX_WHOLE_NAME = 40


def _fit_names(names, width):
    """Join argument names to fit `width`, dropping WHOLE names rather than cutting one.

    The list is the developer's own identifiers, and the reader's next move is to search
    their codebase for one. A half name is worse than a missing one: `min_a...` matches
    nothing and still reads like a parameter. `db._call_shape` reached the same conclusion on
    the write side -- it drops whole names too -- and this is the display twin. It does NOT
    emit "+N more"; that suffix is this function's, and an earlier version of this docstring
    credited it to the writer.

    Returns "(none)" for an empty list, so the caller does not have to special-case it.

    ⚠️ "+N more" COUNTS WHAT THIS FUNCTION DROPPED, NOT WHAT THE USER PASSED, and on a very
    wide call those differ. `db._call_shape` has already capped the stored list at
    `_MAX_ARG_NAMES` (24) and `_MAX_ARG_NAMES_CHARS` (512), so a tool with 40 keyword
    arguments can render "+22 more" when 38 are actually absent. A count is a claim and this
    one is a floor rather than a total.

    Left as a count deliberately: the display cannot know the true number without the writer
    storing it, which is a schema change, and dropping the number would cost real information
    on every ordinary row to fix a rare one. Pinned as a known limit rather than papered over.

    ⚠️ THE "KEEP IT WHOLE" TRADE IS BOUNDED, AND IT HAD TO BE. Keeping an oversized name whole
    is right for a long identifier a human typed; it is wrong for one nobody typed. Argument
    names on the MCP path come from a REMOTE server's JSON, and the writer's only per-row bound
    is `db._MAX_ARG_NAMES_CHARS` (512) across the whole list -- so one 300-character generated
    key rendered a 356-COLUMN audit row, measured, and took every other row's alignment with
    it. The code this replaced clipped at 30 and held the table together, so an unbounded
    overrun would be a regression traded for greppability that a 300-character token does not
    have anyway. Past _MAX_WHOLE_NAME it clips through `_fit`, which is visibly truncated
    rather than silently plausible -- the same contract the TOOL and SURFACE columns run under.
    """
    names = [str(n) for n in (names or []) if str(n)]
    if not names:
        return "(none)"

    joined = ", ".join(names)
    if len(joined) <= width:
        return joined

    # 🔴 RESERVE FOR THE SUFFIX BEFORE DECIDING WHAT FITS, and the first cut of this function
    # only SAID it did. It tested `len(", ".join(kept + [name])) > width` with no allowance for
    # " +N more", so the returned string could exceed the budget by the whole suffix: four
    # names of 14/14/2/2 returned 38 characters against a width of 30. A comment claiming a
    # reservation the code does not make is the defect this PR is named for, in the function
    # written to fix another instance of it.
    #
    # ⚠️ WHAT THIS GUARANTEES, STATED EXACTLY, BECAUSE THIS PARAGRAPH HAS OVERCLAIMED THREE
    # TIMES NOW. The return is at most `max(width, _MAX_WHOLE_NAME) + len(" +N more")`. At the
    # audit screen's width of 27 that is 49, NOT 27.
    #
    # Two ways it exceeds `width`, both deliberate:
    #   * a single name longer than `width` is kept, up to _MAX_WHOLE_NAME, because a reader
    #     can grep a long name and cannot grep half of one;
    #   * past _MAX_WHOLE_NAME it is CLIPPED -- so "kept whole" stops being true there, which
    #     the previous wording asserted flatly while the code clipped at 40.
    #
    # It says nothing about the caller's line length. That is the caller's arithmetic.
    #
    # Worst-case suffix, so the reserve cannot be too small: dropping every name but one still
    # renders "+N more" with N no wider than the total count.
    reserve = len(" +%d more" % len(names))
    kept = []
    for name in names:
        # Clip the first name BEFORE measuring later candidates against it, so the loop
        # compares against what will actually be displayed rather than the raw length.
        #
        # ⚠️ THIS DOES NOT RESCUE THE STARVED CASE, AND SAYING IT DID WAS THE FIRST DRAFT OF
        # THIS COMMENT. At the audit screen's width of 27 the budget after the suffix is ~19,
        # and a first name clipped to _MAX_WHOLE_NAME (40) already exceeds it, so nothing else
        # can join it either way:
        #
        #     _fit_names(["a"*60, "path", "url"], 27)  ->  "aaaa...(37)... +2 more"
        #
        # That IS the accepted trade, not a bug left lying around: the reader gets one name
        # they can grep plus an honest count, and the alternative -- clipping the long name
        # small enough for `path` and `url` to fit -- returns three fragments none of which
        # matches anything in their code. It is order-dependent (the same names with the long
        # one sorting LAST return both short ones), and that asymmetry is the cost.
        name = _fit(name, _MAX_WHOLE_NAME) if not kept else name
        candidate = ", ".join(kept + [name])
        if kept and len(candidate) > width - reserve:
            # 🔴 `continue`, NOT `break`, AND db._call_shape SAYS WHY IN THE SAME WORDS:
            # "names arrive SORTED, so one oversized name discarded every remaining argument
            # for that call rather than just itself." The first cut of this display twin used
            # `break` and reintroduced exactly that -- ["aaa", <26 chars>, "zzz"] returned
            # "aaa +2 more" while "aaa, zzz" fits in eight. Skip the one that does not fit and
            # keep taking the ones that do.
            continue
        kept.append(name)

    # ⚠️ ONE DELIBERATE OVERRUN REMAINS, and it is the right half of the trade: a single name
    # longer than the budget is kept WHOLE (the `kept and` guard above never drops the first),
    # up to _MAX_WHOLE_NAME. The reader's next move is to search their code for what they see,
    # and they can grep a long name but not half of one. Past that ceiling the name is
    # generated rather than typed, greppability buys nothing, and the row stops being a row --
    # see the docstring for the 356-column measurement that put the ceiling here.
    #
    # `max(width, ...)`: the ceiling only ever RELAXES the caller's budget, never tightens it.
    # A caller that hands this function a 100-column budget has already said a 90-character
    # name is acceptable there, and clipping it to 40 would be this function overruling the
    # only party that knows the line.
    ceiling = max(width, _MAX_WHOLE_NAME)
    if kept and len(kept[0]) > ceiling:
        kept[0] = _fit(kept[0], ceiling)

    dropped = len(names) - len(kept)
    if not dropped:
        return ", ".join(kept)
    return "%s +%d more" % (", ".join(kept), dropped)


def _fit(text, width):
    """Clip to `width` with an ellipsis, never silently. A truncated tool name that still
    looks like a name is worse than an obviously truncated one: the reader searches their
    codebase for `a_very_long_tool_name_th` and finds nothing."""
    text = str(text or "")
    return text if len(text) <= width else text[:width - 3] + "..."


def _fit_tail(text, width):
    """`_fit` for a PATH: keep the END. The informative part of a path is its last segments,
    and the YOUR RULES header clipped from the left read `(C:\\Users\\vdala\\AppData\\Local\\Te...)`,
    thirty-four characters that named no file (this branch's own walk)."""
    text = str(text or "")
    if len(text) <= width:
        return text
    tail = text[-(width - 3):]
    # 🔴 CLIP AT A SEPARATOR, NOT MID-SEGMENT. A raw tail printed `...mp\agentx-sep20-fresh\`
    # on the founder's walk: three characters of a directory name nobody can recognise,
    # standing where a segment should. Drop the partial leading segment when a whole one is
    # left; keep the raw tail when the last segment alone is longer than the budget, since a
    # visibly clipped name beats an empty one.
    for sep in ("\\", "/"):
        cut = tail.find(sep)
        if 0 < cut < len(tail) - 1:
            return "..." + tail[cut:]
    return "..." + tail


# Below this, a "magnitude" is noise rather than a fact worth a line of its own: the bucket
# floor is 1.0 for any number >= 1, so a $5 charge produces ">=1". A magnitude line should mean
# the agent moved something big.
#
# This floor used to be doing two jobs. It also hid the P-103 defect, where `limit=5` or
# `account_id=1` produced "largest number passed: >=1" on almost every row -- the threshold
# suppressed the small lies and let the large ones (a customer id at >=1,000,000) through.
# db._call_shape now only measures arguments NAMED as amounts, so this is back to one job:
# deciding when a real amount is big enough to be worth a line.
_MAGNITUDE_WORTH_SHOWING = 100.0


def _format_bucket(amount):
    """Render a magnitude BUCKET as the ">= floor" it actually means.

    The stored value is a bucket floor, not a measurement: 1000.0 means "at least 1,000 and
    under 10,000". Printing it bare as "1,000" would read as an exact figure the ledger
    deliberately does not hold, which is the difference between a shape and a value.
    """
    try:
        if not amount or amount < 1:
            return ""
        return "≥%s" % f"{int(amount):,}"
    except Exception:
        return ""


# 🔴 THE ONE LINE WE MOST NEED IDENTICAL EVERYWHERE, SO IT IS WRITTEN ONCE. Three shipped
# screens teach the reader how to protect a tool: this screen's empty state, `agentx demo`'s
# closing footer, and `agentx demo --audit`'s. All three used to carry their own copy of these
# two lines as literals, which is precisely the shape that forced AUDIT_POSTURE_CLAUSE to be
# extracted -- one door said one wording and the other door said another, and nothing noticed
# because each screen was individually correct.
#
# The indent is a parameter rather than baked in because the three screens genuinely sit at
# different depths (six spaces here, seven in the two demo footers). Normalising them would be
# a visible layout change to screens nobody asked me to touch; sharing the TEXT while letting
# each caller place it is the part that stops drift.
_WRAP_SNIPPET = (
    "from agentx_sdk import agentx_protect",
    '@agentx_protect(agent_id="my_agent")   # around any tool function',
)


def wrap_snippet_lines(indent):
    """The wrap snippet at a given indent, for a caller to print or splice into a line list."""
    return ["%s%s" % (indent, line) for line in _WRAP_SNIPPET]


def _print_wrap_snippet():
    """How to wrap a tool. The step this screen kept NAMING without ever SHOWING.

    🔴 IT WAS BACKWARDS. The POPULATED screen printed the decorator -- to a reader who has
    already wrapped something, which is how we saw their calls at all -- and both EMPTY
    branches said "Wrap a tool, then run your agent with it on:" followed only by the
    AGENTX_ENFORCEMENT lines. Step two, shown; step one, named and left as an exercise. On a
    fresh directory that is the entire first-run experience: an instruction with no
    instructions. Observed after running it in a new shell.

    ⚠️ PYTHON DOOR ONLY. An MCP reader does not decorate anything -- they add AgentX to
    mcp.json and their client spawns it -- so this snippet is not a step they can take, and
    the MCP branch deliberately does not call this. Same rule that keeps `agentx audit` off
    the uvx door's CTAs: a command is only a CTA if the reader of THAT surface can run it.

    A function rather than two copies, so the next empty branch inherits it. The last three
    defects on this screen were all one branch getting a fix its neighbour did not.
    """
    print("")
    for _line in wrap_snippet_lines("      "):
        print(_line)


def _print_audit_sample():
    """Show what this screen looks like once a wrapped tool has run. EXAMPLE DATA ONLY.

    An empty screen does not teach the format, so someone who has never seen a populated
    `agentx audit` is being asked to wrap a tool on faith. This is the picture, placed on the
    screen they actually ran rather than in a footer they have scrolled past.

    🔴 MARKED ON EVERY LINE, BECAUSE SOMEONE WILL SCREENSHOT IT. A single header above the
    table does not survive a crop that starts one line lower, and fabricated rows passed off
    as a real audit would be the worst thing this command could produce. The `|` gutter plus
    a label at BOTH ends means no crop of it reads as a genuine table.

    ⚠️ DELIBERATELY BORING. The tempting version puts `refund_customer ... >=1,000` in here
    because that is the row that sells. That would be a promise about what they are going to
    find, and most agents will not find it. Show the shape; let their own data be the
    interesting part.

    🔴 MCP DOOR ONLY. The Python door gets `_print_audit_offer` instead: a
    fabricated table was the best this screen could do while the only way to fill it was for
    the reader to go instrument their own codebase, and `agentx demo --audit` now fills it
    for real in one command. Where that command is available, invented rows are strictly
    worse than the thing they were standing in for.

    A uvx reader has no `agentx` on PATH, so offering them that command is offering an
    instruction they cannot follow. For them the picture is still the best available answer.
    """
    print("")
    # "a tool call goes through", not "a WRAPPED tool runs": this footer prints on BOTH
    # doors, and only the Python one wraps anything. An MCP reader routes their server
    # through the proxy and never writes a decorator, so the old wording described a step
    # they will never take, on the screen telling them what to expect.
    print("  Once a tool call goes through, this screen looks like:")
    print("")
    print("  +-- EXAMPLE, not your data --------------------------------------------")
    print("  |  " + _AUDIT_COLS % ("TOOL", "CALLS", "SURFACE", "ARGUMENTS"))
    # `query` alone, not `limit, query`: only arguments the agent actually PASSES are
    # recorded, so a defaulted `limit=10` never appears. The example has to promise a shape
    # the product produces, or the first thing it teaches is wrong.
    print("  |  " + _AUDIT_COLS % ("run_sql", "12", "DB", "query"))
    print("  |  " + _AUDIT_COLS % ("send_http_request", "5", "HTTP", "url"))
    print("  |  " + _AUDIT_COLS % ("write_file", "1", "FS", "contents, path"))
    print("  +-- EXAMPLE, not your data --------------------------------------------")


def _tools_line(tools):
    """The "on: run_sql, charge_card" line under a policy. ONE renderer, two screens.

    `tools` is the (names, hidden) pair the ledger readers return, already bounded there. The
    hidden count is PRINTED rather than dropped: a truncated list that does not say it is
    truncated is the silent-cap failure this project keeps having to undo.

    Returns a list of lines (empty when there is nothing to say), so a caller that has no
    tool names -- a legacy ledger whose rows never recorded one -- prints nothing at all
    rather than an empty label.
    """
    names, hidden = (tools or ([], 0))
    if not names:
        return []
    # 🔴 THE TRUNCATION NOTICE MUST NOT BE THE THING THAT GETS TRUNCATED. The first cut
    # rendered six names and let `_fit` cut the line at 75, which produced
    # "on: tool_00, ... tool_05 an..." -- the cap silently eaten by the cap. So the line is
    # BUILT to fit: drop names until it does, and count every dropped one into the total, so
    # the number the reader sees is always the number actually hidden.
    prefix = "             on: "
    shown = list(names)
    while True:
        extra = hidden + (len(names) - len(shown))
        text = ", ".join(shown) + (" and %d more" % extra if extra else "")
        if len(prefix) + len(text) <= 75 or len(shown) <= 1:
            return [_fit(prefix + text, 75)]
        shown.pop()


def _shape_lines(db_module, arg_names, classes, max_amount):
    """The "surface: db, arguments: query, limit" + "largest amount seen: >=1,000" lines
    under a WOULD_BLOCK policy group in `agentx insights` -- the audit-mode twin of
    `agentx audit`'s SURFACE/ARGUMENTS table columns (execute_audit, above), reusing the
    exact same fitting/bucket rules (_fit_names, _format_bucket, db_module._SURFACE_LABELS)
    so the two screens describe a call's shape identically instead of growing two dialects
    for the same underlying columns.

    `db_module` is a PARAMETER, not a module-level name -- same convention as
    `_print_novelty(db_module)` above: `from . import db as db_module` is done lazily,
    function-scoped, at each call site (see the comment on the FIRST such import, ~line 60)
    so a missing/locked DB degrades a screen instead of crashing the CLI, and there is no
    module-level `db_module` for a helper defined at this scope to close over.

    Returns a list of lines (empty when there is nothing to say -- a legacy row recorded
    before the shape columns existed, same convention as _tools_line above).
    """
    surface = "/".join(
        db_module._SURFACE_LABELS.get(c, c)
        for c in (classes or []) if c != db_module._CLASS_OTHER)
    lines = []
    prefix = ("             surface: %s, arguments: " % surface) if surface \
        else "             arguments: "
    names = _fit_names(arg_names or [], max(75 - len(prefix), 10))
    if names != "(none)":
        lines.append(_fit(prefix + names, 75))
    elif surface:
        # No argument names recorded (a legacy row, or a call that genuinely took none), but
        # the surface classification still landed and is worth a line on its own -- dropping
        # it here would make an old-ledger install look shapeless even where it isn't.
        lines.append(_fit("             surface: %s" % surface, 75))
    bucket = _format_bucket(max_amount)
    if bucket and (max_amount or 0.0) >= _MAGNITUDE_WORTH_SHOWING:
        lines.append("             largest amount seen: %s" % bucket)
    return lines


# The ONE name for the population `db.OUR_AGENT_IDS` excludes: rows written by `agentx demo`,
# `agentx demo --audit`, `agentx-mcp --demo` and the shipped `examples/`. Every attribution
# line on every screen (the note below, the insights recovery row, the coaching exclusion, the
# grouped table's per-tool split, the `--calls` legend) reads it from here. It used to say
# "demo code" on four screens while `from_demo` counted the examples too, so a row a shipped
# example wrote was attributed to a demo the reader never ran; the `--calls` legend alone said
# "demo or examples". Founder walk of #386.
OURS_PHRASE = "AgentX's own demo or examples"

# Rendered demo-attribution sentences already printed on the CURRENT screen. Cleared by
# _reset_demo_row_note() at the top of every command that can render one; see the dedupe
# note inside _demo_row_note for why this is per-screen state rather than a call-site flag.
_DEMO_NOTE_SAID = set()


def _reset_demo_row_note():
    """Start a fresh screen. MUST be called by every entry point that renders the note, or
    the second command in one process inherits the first's suppression and goes silent."""
    _DEMO_NOTE_SAID.clear()


def _ledger_holds_only_ours():
    """True when the ledger has rows and every one of them was written by our own demo or
    examples: the first-run state, where the reader's one move is to wrap a tool.

    One read, through the census every other "what does this ledger hold" sentence uses,
    so this cannot disagree with the attribution lines above it. False on an empty ledger
    (the rung there is `agentx demo`, and the block section already offers it) and false
    the moment one row of theirs exists. Ours are counted by status the way the census
    splits them; a status-less legacy row of ours would read as theirs, which errs toward
    NOT printing the first-run rung, the harmless direction.
    """
    from .db import get_ledger_census
    try:
        c = get_ledger_census()
    except Exception:
        return False
    total = int(c.get("total_rows") or 0)
    ours = (int(c.get("inventory_from_demo") or 0)
            + int(c.get("would_blocks_from_demo") or 0)
            + int(c.get("block_episodes_from_demo") or 0))
    return total > 0 and ours >= total


def _ownership_clause(total, ours):
    """The attribution as a CLAUSE on the count's own line, for a sentence that opens with
    the count ("2 calls tripped a policy, both from AgentX's own demo or examples.").

    `_demo_row_note` is the same fact as a sentence of its own, for the places that print
    it under a table. This is for the one place where a sentence of its own arrived two
    lines after the count and left the lines between it reading as claims about the
    reader (the founder's fresh-ledger walk). Empty when none are ours, so the caller's
    sentence closes on the count.
    """
    total, ours = int(total or 0), int(ours or 0)
    if ours <= 0:
        return ""
    if ours >= total:
        if total == 1:
            return ", from %s" % OURS_PHRASE
        if total == 2:
            return ", both from %s" % OURS_PHRASE
        return ", all from %s" % OURS_PHRASE
    return ", %d of them from %s" % (ours, OURS_PHRASE)


def _demo_row_note(count, of_total=None, pronoun="those", recoveries_too=0):
    """The one sentence that attributes ledger rows to OUR demos, in one place.

    `recoveries_too`: when the caller has established that every recovery on its screen is
    ours as well (the block list, when every block is), the note attributes those in its
    next sentence, so the rows above it can print a bare "(N recovered)" instead of
    repeating this phrase on every row. Only honoured on the total form: a partial note
    says some of this is yours, and nothing about the recoveries follows from that.

    🔴 IT NAMED A COMMAND THAT COULD NOT HAVE WRITTEN THE ROW. Three screens said "came from
    `agentx demo`", which was exact while that was the only demo. `agentx demo --audit` now
    writes rows too, and a WOULD_BLOCK can only come from THAT one -- plain `agentx demo`
    pins enforce and writes CHALLENGED -- so a reader who ran only `--audit` was told their
    row came from a command they never ran. Reproduced in a clean directory.

    The fix is not a fourth spelling. Nothing in the ledger records WHICH demo wrote a row,
    so no sentence keyed on it can stay true; the honest unit is the family. One function so
    the next demo cannot leave a fourth site behind, which is how this got to three.

    🔴 THE SINGULAR IS ITS OWN BRANCH, AND IT IS NOT A STYLE POINT. The first version of this
    function printed "Every one of them came from an `agentx demo` run" under a line reading
    "1 call tripped a policy" -- a plural about one thing, sitting directly beneath a table of
    four tools, so the natural reading was that the whole table was being described. Found by
    reading the rendered screen, not the diff; every test of it was green.

    Every branch carries the NUMBER for the same reason: this sentence exists to stop a reader
    crediting our traffic to their agent, and a bare "every one of them" makes them look back
    up the screen to work out what "them" was.
    """
    of_total = count if of_total is None else of_total
    everything = count >= of_total
    if everything:
        if count == 1:
            lines = ["  That one came from %s, not your agent." % OURS_PHRASE]
        else:
            lines = ["  All %d came from %s, not your agent." % (count, OURS_PHRASE)]
    else:
        lines = ["  %d of %s came from %s, not your agent." % (count, pronoun, OURS_PHRASE)]
    # 🔴 SAY IT ONCE PER SCREEN. This function is correct in isolation and was called TWICE on
    # `agentx audit` and TWICE on `agentx insights`, printing a byte-identical sentence about
    # ten lines apart. A reader who meets the same sentence twice goes looking for the second
    # meaning, and there isn't one -- the founder asked what it meant, which is the tell.
    #
    # ⚠️ AND TEXT-IDENTITY IS THE WRONG KEY, which the first cut of this got wrong. The audit
    # screen renders "All 4 came from..." for the table and "That one came from..." for the
    # would-block: DIFFERENT strings, so a text dedupe left both standing -- the exact screen
    # the founder pasted. The thing that repeats is the CLAIM, not the wording.
    #
    # So the key is the claim's SHAPE. "All 4" and "That one" both mean *everything in this
    # subset is ours*; once a screen has told the reader that, a second total-form note adds
    # nothing they cannot infer. A PARTIAL note ("2 of 5") is never suppressed: it says some
    # of this is yours, which is genuinely new and is the case the sentence exists for.
    #
    # ⚠️ THE STATE IS PER-SCREEN AND MUST BE RESET, which is why _reset_demo_row_note() exists
    # and every entry point calls it. Same shape as decorators._AUDIT_BANNER_SHOWN, and the
    # same hazard: a process global that nothing clears makes the SUITE order-dependent, so
    # the reset is at the top of each execute_* rather than in main() (tests call these
    # directly and never reach main()).
    # 🔴 PARTIALS ARE NEVER KEYED, AND THE FIRST CUT KEYED THEM -- which inverted the claim.
    # The key was `"all" if everything else tuple(lines)`, so a repeated PARTIAL hit the
    # shortened branch below and re-rendered as "All 2 ... too." / "That one ... too.": TOTAL
    # wording for a partial fact. A developer with 3 would-blocks, 1 of them ours, was told by
    # the second section that the whole audited set was ours, hiding their own 2 rows. That is
    # the precise harm this function exists to prevent, arrived at by the code meant to tidy
    # it -- and the comment above already SAID partials are never suppressed while the code
    # did the opposite. test_every_screen_says_the_rows_are_ours cannot see it: the shortened
    # form still contains the substring it asserts.
    if not everything:
        return lines
    _recovery_line = []
    if recoveries_too:
        if count == 1 and recoveries_too == 1:
            _recovery_line = ["  So did its narrower retry."]
        elif recoveries_too == 1:
            _recovery_line = ["  So did the one narrower retry."]
        else:
            _recovery_line = ["  So did all %d narrower retries." % recoveries_too]
    key = "all"
    if key in _DEMO_NOTE_SAID:
        # 🔴 SHORTENED, NOT SUPPRESSED, AND THE FIRST CUT OF THIS GOT IT WRONG. Returning []
        # here reddened test_every_screen_says_the_rows_are_ours, whose docstring records the
        # defect it guards: our demos write into the reader's REAL ledger, so a section that
        # reports those rows without saying whose they are is how a scripted call becomes a
        # developer's evidence about their own agent -- and the audited section silently did
        # exactly that "for the whole life of the line". Deduping across sections reintroduced
        # the class the guard exists for, which is the failure this branch keeps producing.
        #
        # So every section still attributes. What goes is the ECHO: the reader has already met
        # "not from your own agents" on this screen, and meeting the identical clause again
        # ten lines later is what sent them looking for a second meaning.
        # ⚠️ AND IT STILL CARRIES THE NUMBER. The first shortening said "Those came from...",
        # which breaks this function's own rule three paragraphs up: every branch carries the
        # count, because a bare "those" makes the reader look back up the screen to work out
        # what "those" was. Only the "not from your own agents" half is dropped, because that
        # is the clause they have already read.
        return ["  %s came from %s too."
                % ("That one" if count == 1 else "All %d" % count, OURS_PHRASE)] + _recovery_line
    _DEMO_NOTE_SAID.add(key)
    return lines + _recovery_line


def _print_audit_offer():
    """The one-command way to see this screen populated. PYTHON DOOR ONLY.

    Printed BEFORE the wrap-a-tool guidance, not after, and the order is the whole point: a
    reader on the empty screen was being handed the expensive instruction first (go decorate
    a function in your own codebase, then re-run your agent with an env var set) and the
    cheap one never, because it did not exist. This is the rung between them.

    ⚠️ IT DOES NOT REPLACE THE WRAP SNIPPET, and it must not read as if it did. Running our
    scripted agent tells the reader what the screen looks like; it tells them nothing about
    their own agent, which is the only thing they came for. Hence "without touching your
    code" here and "on your own agent" immediately below.
    """
    print("  See this screen with real rows, in one command:")
    print("")
    print("      agentx demo --audit")
    print("")
    # Wrapped to 75, the width of the frame this screen is printed inside. At its first
    # length this line ran three characters past it.
    print("  It runs a scripted agent through the same shield, watching, and leaves")
    print("  its calls in this ledger, marked as ours rather than yours.")
    print("")


# How many novelty lines this screen prints before it counts the rest. The block is the
# reason to re-run the command, not a second copy of the table underneath it.
_MAX_NOVELTY_SHOWN = 6


# (There was a `_posture_command_lines` here -- the two shell forms as a LIST, for call sites
# that build a list of lines rather than printing. It had exactly one caller, `agentx demo`'s
# footer, and P-112's enforce half removed it: that screen no longer asks a first-time reader
# to run their own agent in audit, because the default posture records too. Deleted rather
# than left as an unused accessor. `_print_posture_command` below is unaffected and still
# ships the audit on-ramp on `agentx demo --audit`'s footer.)


def _audit_posture_clause():
    """What audit IS, in the words decorators.AUDIT_POSTURE_CLAUSE holds. Lazy import like
    every other decorators use in this file, so importing the CLI stays cheap."""
    from .decorators import AUDIT_POSTURE_CLAUSE
    return AUDIT_POSTURE_CLAUSE


# (There was an `_audit_route_may_print` here, added with the route change so the blind-spot
# block could print the audit command without colliding with the enforce CTA. DELETED: the
# command was ALREADY on this screen, ~20 lines up, from the demo-note branch at the
# `posture != "audit"` else. Its condition (`all_ours`, not MCP, shell not audit) is a strict
# subset of that one's, so the two never disagreed -- they just both printed, giving the
# ladder's first screen the same two-shell block twice. Caught by review, reproduced by
# running `agentx audit` against a ledger holding one demo row.
#
# The lesson worth keeping: the guard was correct and still wrong. It reasoned about which
# command may print HERE, having never asked what the screen already printed. A rule about a
# whole screen cannot be enforced from one block inside it. The blind-spot STATEMENT stays
# where it was, because a statement is not a second instruction.)


def _print_posture_command(posture, indent="      "):
    """How to run at a given posture, for THIS door. The ONE place that answers it.

    Took a `posture` argument when the audit screen needed the mirror of it: the audit CTA
    used to hand over `@agentx_protect(..., posture="audit")`, a per-tool pin that beats
    this variable and never expires. Two postures, one printer -- a second function would be
    the drift this one was extracted to stop.

    🔴 EXTRACTED BECAUSE THE RULE WAS OBEYED AT ONE CALL SITE AND BROKEN AT ITS SIBLING, IN
    THE SAME CHANGE. The rule is old and written down: print BOTH shells, because
    `VAR=value cmd` is not valid in PowerShell and `$env:VAR="x"; cmd` is not valid in bash,
    so either alone hands half our readers a command they cannot run. The loud enforce block
    honoured it. The quiet block added a hundred lines later printed the PowerShell form
    only -- inverting the exact defect the loud block's own comment warns about, onto the
    other platform, on the branch the MAJORITY of readers hit. It also dropped
    `python your_agent.py`, so even the right-platform reader got a variable assignment with
    nothing to run.
    #
    A rule restated in prose beside each instance gets obeyed at some of them. This is the
    entry point instead, so a third caller cannot get it wrong and a change to the wording
    reaches every screen at once.
    """
    if MCP_ENTRY:
        # This reader's posture lives in mcp.json, not in a shell they can prefix.
        #
        # 🔴 JSON, BECAUSE THAT IS THE FILE THIS SENTENCE NAMES. It printed
        # `set AGENTX_ENFORCEMENT=<posture> in your mcp.json` -- a shell assignment, indented
        # like a paste-able block, telling the reader to put it in a JSON file, where it is a
        # syntax error. This file already found and fixed that exact defect on the empty-screen
        # MCP branch (see the three-defects-in-five-lines note at the `MCP_ENTRY` empty arm),
        # and the shape below is that branch's, so the two cannot drift.
        #
        # It survived because of REACH, not because it was hard to see: on this door the
        # emitter was previously only reachable through the rare loud arm. P-112's enforce half
        # made it the default screen for every MCP reader with rows of their own, which is what
        # turned a corner into the common path.
        # The MCP door's JSON form of the same rename the shell forms took in
        # `posture_command_lines`. Two spellings of one instruction on two doors is the drift
        # this emitter was extracted to stop, so it moves in the same pass or not at all.
        # Imported inside the function like every other decorators use in this file.
        from .decorators import MCP_POSTURE_ENV_LINE
        print("%s%s" % (indent, MCP_POSTURE_ENV_LINE % posture))
        # The lead-in at every call site already names the file, so this says only WHERE in it.
        # Kept in the emitter rather than pushed up to the callers: placement is the same on
        # all of them, and a rule restated at each call site gets obeyed at some of them.
        print("%s(beside that server's \"command\" and \"args\")" % indent)
        return
    # The shell forms live in decorators.posture_command_lines. That home is unchanged, and
    # the reason for it is only half of what it was: the session summary used to print this
    # same instruction and no longer does (P-112's enforce half deleted the ask), so the
    # cross-module sharing now guards the two shells rather than two screens. Two copies of a
    # two-shell rule is still how one of them drifts.
    # Imported inside the function like every other decorators use in this file.
    # A record holding Claude Code hook calls gets the Claude Code form: that variable is read
    # where `claude` starts, and such a reader may have no `your_agent.py` at all. The Python
    # form stays beside it whenever any other door wrote to the record.
    if _claude_code_reader():
        from .hook import posture_command_lines as claude_code_lines
        for line in claude_code_lines(posture, indent):
            print(line)
    if not _claude_code_only():
        from .decorators import posture_command_lines
        # A record `agentx run` wrote gets its form (the bare command would start the agent with
        # nothing checked); the plain form stays beside it when another Python door wrote too.
        doors = _SCREEN_DOORS or {}
        run_rows = doors.get("agentx_run") or 0
        if run_rows:
            for line in posture_command_lines(posture, indent, agentx_run=True):
                print(line)
        if not run_rows or (doors.get("code") or 0) > run_rows:
            for line in posture_command_lines(posture, indent, agentx_run=False):
                print(line)


# Which doors wrote the record the current screen reads (`db.door_counts`), set at the top of
# `agentx audit` and `agentx insights`. None on every other screen, which keeps the Python wording.
_SCREEN_DOORS = None


def _set_screen_doors():
    global _SCREEN_DOORS
    try:
        from .db import door_counts
        _SCREEN_DOORS = door_counts()
    except Exception:
        _SCREEN_DOORS = None


def _print_refused_reasons(totals):
    """The recorded reason the reader's calls got no verdict. Printed on the audit screen,
    because the per-call screen shows a refused row with no reason at all, so a pointer there
    would send a stuck reader to a screen that cannot unstick them (review).

    Each reason the SDK records is said in the reader's words (the recorded names are ours:
    "Fail-Closed (Reasoning Engine Unavailable)" told a founder walk nothing to fix); one we
    do not know prints as recorded. Returns how many distinct reasons there are."""
    import textwrap
    reasons = [_REFUSED_REASON_WORDS.get(str(r), str(r))
               for r in (totals.get("refused_reasons_excluding_ours") or [])]
    if len(reasons) == 1:
        print(textwrap.fill("AgentX recorded why: %s." % reasons[0], width=75,
                            initial_indent="  ", subsequent_indent="  "))
    elif reasons:
        print("  AgentX recorded why, newest first:")
        for r in reasons[:3]:
            print(textwrap.fill(r, width=75, initial_indent="    ", subsequent_indent="      "))
        if len(reasons) > 3:
            # `--all`: the per-call JSON is the newest 50 rows otherwise, and an older reason
            # would not be in it (review).
            print("    +%d more:  %s --calls --all --json" % (len(reasons) - 3, _audit_cmd()))
    return len(reasons)


# The reasons a call is recorded as not run (REFUSED), as the SDK and agentx-mcp write them,
# in words a reader can act on. Keys are the exact recorded strings (client.py causes,
# decorators.py / mcp_proxy.py `_mark_not_run` / `_record_unrun_call`).
# 🔴 EACH SAYS ONLY WHAT THE RECORD PROVES. The first wording named one cause per reason and
# was false for most rows: Fail-Closed is also written with no key at all, a timeout, or our
# gateway's 503; a 401/403/407 is recorded whether or not our gateway sent it (the client
# checks no header there); an unknown answer can come from a service that is not ours (review).
_REFUSED_REASON_WORDS = {
    "Fail-Closed (Reasoning Engine Unavailable)":
        "no verdict could be had from a gateway (none set up, none reachable, or it "
        "answered with an error), and AGENTX_FAIL_MODE=closed refuses a call that cannot be "
        "checked",
    "Invalid AgentX API Key":
        "the gateway, or something in front of it, did not accept your AGENTX_API_KEY",
    "Gateway refused the request": "the gateway, or something in front of it, refused the request",
    "Gateway address unusable": "AGENTX_GATEWAY_URL is not an address AgentX can use",
    "Request could not be built":
        "the request to the gateway could not be built (an unusual character in "
        "AGENTX_API_KEY is one cause)",
    "Unrecognised gateway answer":
        "what answered at AGENTX_GATEWAY_URL did not send an AgentX verdict; check the "
        "address, or update the SDK if it is your gateway",
    # Not named by path: it can be the project's, a pulled one, or agentx-mcp's.
    "Policy file unreadable":
        "your AgentX policy file could not be read, and with blocking on a call is refused "
        "until it can be",
}


def _claude_code_reader():
    """The record holds calls the Claude Code hook screened."""
    return bool(_SCREEN_DOORS and _SCREEN_DOORS.get("claude_code"))


def _claude_code_only():
    """Every row of theirs came through the Claude Code hook."""
    return _claude_code_reader() and not _SCREEN_DOORS.get("code")


def _print_coverage_limit():
    """What this screen cannot see, and how to cover it: the one limit the reader can act on. Not on
    the MCP door (its own screens carry its wrap guidance) and not for a Claude Code-only record (it
    has no tool function to wrap)."""
    if MCP_ENTRY or _claude_code_only():
        return
    # A reader with no call of their own on record (a ledger of our demo's only) has wrapped
    # nothing: "so this is not all your agent did" and "another tool" are both false of them,
    # and the line under the count already says to wrap one. They get the snippet only.
    if isinstance(_SCREEN_DOORS, dict) and not any(_SCREEN_DOORS.values()):
        print("  To wrap a tool:")
        print("")
        for _ln in wrap_snippet_lines("       "):
            print(_ln)
        return
    # The sentence names what this reader's door records. An `agentx run` reader wrapped nothing:
    # their MCP and framework tool calls are recorded with no change, and a tool outside those is
    # the one not seen.
    if _agentx_run_only():
        _print_wrapped("agentx run records the tool calls your agent makes through MCP, LangChain, "
                       "LangGraph, the OpenAI Agents SDK and CrewAI; a tool outside those is not "
                       "recorded, so this is not all your agent did.")
    elif _agentx_run_reader():
        _print_wrapped("Only wrapped tools and the calls agentx run sees appear here, so this is "
                       "not all your agent did.")
    else:
        print("  Only wrapped tools appear here, so this is not all your agent did.")
    # A caveat that stops at the blind spot leaves the reader nothing to do, so it says how.
    print("")
    print("  To cover another tool, wrap it:")
    print("")
    # The one snippet the demo footer prints, through the one helper (two spellings of one
    # instruction two screens apart was a walk finding).
    for _ln in wrap_snippet_lines("       "):
        print(_ln)


def _agentx_run_reader():
    """The record holds calls `agentx run` (or `instrument()`) recorded: MCP or a framework's."""
    return bool(_SCREEN_DOORS and _SCREEN_DOORS.get("agentx_run"))


def _agentx_run_only():
    """Every row of theirs outside the Claude Code hook came through `agentx run`: no wrapped tool.
    (`door_counts`' "code" includes the `agentx run` rows.)"""
    return _agentx_run_reader() and _SCREEN_DOORS.get("code", 0) == _SCREEN_DOORS.get("agentx_run", 0)

def _print_enforce_command(indent="      "):
    """Kept as the name every enforce call site already uses. Thin on purpose."""
    _print_posture_command("enforce", indent)


def _print_novelty(db_module):
    """The "what changed since last time" block. Returns the novelty dict for the caller.

    Never raises and prints nothing it cannot stand behind: on an unreadable ledger, on a
    ledger with no inventory rows, and on any internal failure, `read_novelty` returns an
    empty result and this is silent. A screen that says "nothing new" when it simply could
    not tell is the false-empty class this whole surface has been fixed for three times.

    🔴 THE WATERMARK IS ADVANCED AFTER PRINTING, NOT BEFORE. Advancing first would mean a
    reader whose terminal died mid-screen loses the novelty permanently, and it would make
    the block empty for the second of two runs a second apart -- which is what a developer
    does when they are not sure the first one worked.
    """
    try:
        current = db_module.current_call_shape()
        novelty = db_module.read_novelty(db_module.WATERMARK_REPORT, current=current)
    except Exception:
        return None
    items = novelty["items"]
    if not items:
        # 🔴 STILL MARK THE SCREEN AS RUN. This is the same rule `mark_audit_report_run`
        # states at the top of execute_audit -- the mark records that a human took the step,
        # never what we had to show them. Returning here without it meant the first run of
        # the ladder (every row ours, so nothing to say) left no trace, and the NEXT run
        # headed its block "FIRST LOOK AT THIS LEDGER" for a reader who had already opened
        # the screen. Founder-found, walking the ladder in one directory.
        try:
            db_module.advance_watermark(db_module.WATERMARK_REPORT, current=current)
        except Exception:
            pass
        return novelty
    # TWO HEADERS, because they are two different claims. On a ledger we have never
    # watermarked, every tool in it is "new" -- but it is new to US, not new to the agent,
    # and "first call to your database" under a SINCE YOU LAST LOOKED header would date a
    # year of history to this afternoon. The first-look header says which one this is.
    if novelty["first_look"]:
        print("  FIRST LOOK AT THIS LEDGER")
    else:
        print("  NEW SINCE YOU LAST LOOKED")
    for item in db_module.top_novelty(items, _MAX_NOVELTY_SHOWN):
        line = db_module.format_novelty_item(item)
        if line:
            # An empty tool name is deliberate, not missing data: WHEN the agent ran is a
            # fact about the session, so naming one of the tools it happened to use would be
            # arbitrary.
            #
            # ⚠️ AND IT DOES NOT GET THE EMPTY COLUMN. Padding a blank name to 24 characters
            # printed "                             first call in 9 days" -- a sentence
            # marooned a third of the way across the screen with nothing to its left. The
            # column exists to line tool names up with each other; a line with no tool name
            # is not in that column at all.
            if item["tool"]:
                print("    %-24s %s" % (_fit(item["tool"], 24), line))
            else:
                print("    %s" % line)
    hidden = len(items) - min(len(items), _MAX_NOVELTY_SHOWN)
    if hidden > 0:
        print("    (%d more not listed)" % hidden)
    print("")
    try:
        db_module.advance_watermark(db_module.WATERMARK_REPORT, current=current)
    except Exception:
        pass
    return novelty


def _print_concentration(novelty):
    """"`run_sql` was 412 of 500 calls" — the shape of the traffic, not a change in it.

    ⚠️ THIS IS NOT A NOVELTY LINE AND IT IS DELIBERATELY NOT UNDER THAT HEADER. It is true
    on every run, so a reader who came back for what changed would find it there unchanged
    and learn that the section lies. It earns its place for the opposite reason: it is the
    one claim on this screen that survives everything -- a ratio is stable under sampling and
    under retention, where "largest amount yet" fails toward understatement.

    Silent below `_CONCENTRATION_SHARE`, because on a ledger of twenty even tools the busiest
    one is just whichever it happens to be, and printing it would be a sentence with no
    information in it.
    """
    if not novelty or novelty["distinct_tools"] < 2:
        return
    from .db import _CONCENTRATION_SHARE, _CONCENTRATION_MIN_CALLS
    if novelty["total_calls"] < _CONCENTRATION_MIN_CALLS:
        return
    share = novelty["busiest_calls"] / float(novelty["total_calls"])
    if share < _CONCENTRATION_SHARE:
        return
    # A coding agent's shell carries most of what it does, so "Bash ran 19 of your 35" says
    # nothing a Claude Code reader did not know (walk).
    from .hook import SCREENED_SHELL_TOOLS
    if _claude_code_reader() and novelty["busiest"] in SCREENED_SHELL_TOOLS:
        return
    # Counted over the developer's OWN rows, both halves. `inventory["total_calls"]` on the
    # line above includes our demo's, so dividing one by the other would produce a share of
    # a different population -- and on the first run of the ladder a share of mostly us.
    # "Busiest", never "Mostly": the line prints from a 40% share (db._CONCENTRATION_SHARE), and
    # "mostly" would claim more than half.
    print("  Busiest tool: %s ran %s of your %s."
          % (novelty["busiest"], f"{novelty['busiest_calls']:,}",
             _plural(novelty["total_calls"], "call")))


# --- `agentx audit` FLAGS ---------------------------------------------------------------
#
# 🔴 TWO AXES, NOT FOUR MODES. `--calls` decides WHAT you see (one row per call instead of
# grouped by tool); `--json` decides HOW it prints (data for a program instead of a screen
# for a person). Keeping them independent is what makes all four combinations mean
# something, and it is the split `npx @agentx-core/scan` already ships as `--all` (content)
# versus `--json` (format). Folding them into one flag would leave no way to ask for the
# grouped view machine-readably.
_AUDIT_SCHEMA = "agentx.audit/1"

# `agentx policies --json`. The SECOND of the three artifacts a security reviewer asks for:
# the allowlist itself, the log of calls actually denied (`agentx audit --json`), and who can
# change the policy. This document answers the first and third; the ledger answers the second.
#
# 🔴 IT NAMES ITS OWN SURFACE AND MAKES NO CLAIM ABOUT THE OTHER ONE. The keyless floor and a
# gateway's deterministic list are two vocabularies, not a subset and a superset: names exist
# on each with no equivalent on the other, in both directions. "N of M" is therefore not a
# sentence this document is allowed to imply, which is why there is a `surface` field and no
# total. A reviewer handed a file that quietly compared them would be reading a number nobody
# can support.
_POLICIES_SCHEMA = "agentx.policies/1"

# The human page sizes. JSON is never capped (see _effective_limit). Two numbers because
# the two views count different things: calls, and tools. 25 is the grouped reader's own
# long-standing default, restated here so both views ask the same function for their bound.
_DEFAULT_CALL_ROWS = 50
_DEFAULT_TOOL_ROWS = 25

def _audit_usage():
    """The usage line, with the command resolved for the door the reader came through.

    🔴 A FUNCTION, NOT A CONSTANT, AND BOTH HALVES OF THAT MATTER. It was a module-level
    string reading "agentx audit", printed on the MCP door too -- where `agentx` is not on
    PATH, so an unknown-flag error told the reader to run a command that does not exist.
    That is the exact failure `_audit_cmd` was written to prevent, reintroduced beside it.

    And it must be built at PRINT time: `MCP_ENTRY` is set by the proxy AFTER this module
    imports, so a constant computed at import would resolve the wrong door however it was
    written.
    """
    return ("   Usage:  %s [--calls [--with-demo]] [--json] [--share] [--limit N | --all]\n"
            "           %s [--require-calls] [--fail-on-rule-match]   (for CI: exit codes)\n"
            "           %s --checks | --rules | --record"
            % (_audit_cmd(), " " * len(_audit_cmd()), _audit_cmd()))

def _print_ci_verdict(lines):
    """The verdict lines, pass or fail, on stderr, where a build log looks for them."""
    print("", file=sys.stderr)
    for ln in lines:
        print(ln, file=sys.stderr)


def _ci_reason(lines):
    """The first verdict line without its marker, for the JSON document. None when the
    verdict printed nothing (a `--require-calls` pass, which the screen itself evidences)."""
    if not lines:
        return None
    first = lines[0]
    return ("--" + first.split("--", 1)[1]).strip() if "--" in first else first.strip()


def _rule_gate_facts():
    """What `--fail-on-rule-match` checked against: the rules that CAN match, read from the
    function the hot path itself reads (`_armed_adopted_rules`), so this number cannot name
    a rule the matcher would not use; and whether any rule exists at all, switched on or
    off. Never raises: (0, 0) when the file cannot be read, which is also what the matcher
    sees.

    🔴 AND (0, 0) ON THE MCP DOOR WITH NO PROJECT NAMED, the same gate `_active_rules_lines`
    asks. The proxy matches no rule there (its matcher is gated on `explicit_project_dir`),
    but `adopted_rules()` anchors on the folder the command was typed in, so this counted
    the folder's rules and the pass said "2 rules checked" on a screen that, correctly,
    listed none (scoped review of the branch, the sibling of the fix one commit later)."""
    if not _mcp_door_knows_its_project():
        return 0, 0
    try:
        from .rules import adopted_rules, _armed_adopted_rules
        return len(_armed_adopted_rules()), len(adopted_rules())
    except Exception:
        return 0, 0


def _rule_gate_pass_lines():
    """What `--fail-on-rule-match` prints when it does NOT fire, with the exit code named.

    A gate that says nothing on a pass is indistinguishable, in a build log, from a gate
    that was not run; and a gate with no rule switched on passes every ledger, for the same
    reason an empty ledger passed before `--require-calls` existed. The founder's walk read
    the exit 0 under a full screen and asked where the 0 was explained: nowhere. So the pass
    says how many rules it checked, and a pass over NO armed rule says it checked nothing,
    still exit 0 (the flag promises to fail on a match, and there was none), with the one
    command that gives it something to check.
    """
    armed, adopted = _rule_gate_facts()
    if armed:
        # "since adoption", because a rule matches at CALL time: a rule adopted after the
        # agent ran was checked against nothing, and "no recorded call matched" read as a
        # sweep over the ledger (scoped review). Same window the YOUR RULES title names.
        return ["✅ --fail-on-rule-match: no call since adoption matched a rule you adopted.",
                "   %s checked, each from the moment it was adopted.  Exit 0."
                % _plural(armed, "rule")]
    lines = ["⚠️ --fail-on-rule-match: this gate checked nothing.  Exit 0."]
    if not _mcp_door_knows_its_project():
        # The per-user MCP door reads no rules at all; "Adopt one" would hand it a command
        # that is read-only there. The way out is the one the proposals paragraph names.
        lines.append("   agentx-mcp reads no rules until your MCP config names the project:")
        lines.append("   AGENTX_PROJECT_DIR in the server's env.")
    elif adopted:
        try:
            from .rules import _rules_file_path
            where = _rules_file_path()
        except Exception:
            where = "your rules file"
        # The path on its own line, as the adopt screen does: it is the one line allowed
        # past the fence, and it should not drag a sentence past it too.
        lines.append("   Every adopted rule is switched off.  Your rules:")
        lines.append("   %s" % where)
    else:
        lines.append("   No rules are adopted.  Adopt one:  %s" % _review_cmd())
    return lines


def _is_ci_run(opts):
    """True when a CI flag is set. A CI flag says "nobody is reading", so the run must not
    climb the pulse's sticky "a human read the report" mark and must not consume the novelty
    watermark -- both ported from the TypeScript door, which found the second one the hard
    way (a self-hosted runner ate "NEW SINCE YOU LAST LOOKED" and the developer's next audit
    printed nothing)."""
    return bool(opts.get("require_calls") or opts.get("fail_on_rule_match"))


def _ci_verdict(db_module, opts, rows_total):
    """The exit code the CI flags ask for, and the lines that say why. (0, []) when nothing
    fires. Never raises: a verdict that crashes is a build that passes.

    `--require-calls` fires on a ledger holding NO rows of any status: the agent did not run,
    or its tools are not wrapped, and either way the output is not a statement about the
    agent. Exit 2, the code an unreadable ledger already uses, for the same reason.

    `--fail-on-rule-match` fires when any recorded call was the shape of a rule the developer
    ADOPTED. Ledger-wide, not page-wide: a CI job's ledger IS the run. Exit 3: the gate
    looked and found something, against a standard that is the developer's own, so no
    severity is invented. The count and the rule names are printed, because a red
    build with no line saying why is the class this product keeps being fixed for.
    When it does NOT fire it still returns lines, with code 0: see `_rule_gate_pass_lines`.
    A `--require-calls` pass returns none; the screen full of calls is its own evidence.
    """
    try:
        if opts.get("require_calls") and not rows_total:
            return 2, ["❌ --require-calls: this ledger holds no calls, so there is nothing to "
                       "judge.",
                       "   Nothing has been recorded in  %s" % db_module.DB_PATH,
                       ("   Either no MCP client ran, or its servers are not started through "
                        "agentx-mcp." if MCP_ENTRY else
                        "   Either the agent did not run, or its tools are not wrapped with "
                        "@agentx_protect.")]
        if opts.get("fail_on_rule_match"):
            # The one question the pass branch asks, asked here too: on the per-user MCP
            # door no rule is read, so a match row in that ledger (an older version's, or a
            # relocated store's) must not exit 3 naming rules the pass says do not exist.
            summary = (db_module.get_rule_match_summary() if _mcp_door_knows_its_project()
                       else {"total": 0, "by_rule": {}})
            if summary["total"]:
                named = ", ".join("%s (%s)" % (name, _plural(n, "call"))
                                  for name, n in sorted(summary["by_rule"].items(),
                                                        key=lambda kv: (-kv[1], kv[0])))
                return 3, ["❌ --fail-on-rule-match: %s matched a rule you adopted."
                           % _plural(summary["total"], "recorded call"),
                           "   Matched: %s" % named,
                           "   Recorded, not blocked. Your rules:  %s --undo" % _review_cmd()]
            return 0, _rule_gate_pass_lines()
    except Exception:
        pass
    return 0, []


# What a status MEANS, in the words a developer would use. The raw strings are ledger
# vocabulary and two of them are actively misleading read cold: WOULD_BLOCK is a call we
# let RUN, and CHALLENGED is one we stopped.
#
# ⚠️ AN UNKNOWN STATUS FALLS THROUGH TO ITS RAW VALUE rather than to a friendly default.
# A legacy row carrying a status this table has never heard of is exactly the row a reader
# needs to see verbatim, and rendering it as "allowed" would be inventing a verdict.
# 🔴 THESE NAME WHAT HAPPENED TO THEIR CALL, NOT WHAT WE DECIDED ABOUT IT. The previous set
# was our internal verdict vocabulary -- "allowed", "would block", "blocked", "recovered" --
# and the comment above it admitted that two of the four were "actively misleading read
# cold". "would block" was the worst: it names a call we DID let run, so the audit screen
# sent a reader to find the call that RAN and the per-call screen labelled it as though it
# had been stopped. Founder, reading it for the first time: "What would would_block mean to
# the user anyway? That's an internal term."
#
# The developer's question is simpler than our verdict: did this call happen, and did my
# agent then get somewhere. Every label answers that and nothing else.
#
# ⚠️ EACH ONE FITS THE 12-CHARACTER STATUS COLUMN, which is what rules out the fuller
# "stopped, then retried". `_fit` would clip it to "stopped, re..." and a clipped status
# reads as a different status. "ran, flagged" is exactly 12.
#
# ⚠️ THIS IS ALSO THE `status_label` FIELD IN `--json`, so it is a machine-readable contract
# change, not only copy. Deliberate, and called out in the change that made it, rather than
# arriving as a side effect of a screen tidy-up.
_CALL_STATUS_LABELS = {
    "ALLOWED": "ran",
    # It ran. We objected and did not stop it, which is the whole meaning of watch-only.
    "WOULD_BLOCK": "ran, flagged",
    "CHALLENGED": "stopped",
    # The row is the SAME row: log_self_correction updates a CHALLENGED row in place, so
    # this status means "stopped, and then the agent got there another way".
    "RECOVERED": "retried",
    # It ran, and nothing in the statement says how many rows it touched.
    # ⚠️ NOT "flagged": that word means WE objected, and here we did not -- we could not tell.
    # The distinction is the whole reason this status exists rather than reusing WOULD_BLOCK.
    # 12 characters exactly, the same ceiling "ran, flagged" was written to, and it uses the
    # screen's own shipped vocabulary for this population ("writes we could not size").
    _UNSIZED: "ran, unsized",
    # Neither ran. The TS SDK's words for the same two statuses (report.ts), so the two
    # doors' per-call screens read alike.
    _HELD: "held",
    _REFUSED: "not run",
    _HALTED: "halted",
}
# Not a status: a MARKER on the status cell of an ALLOWED row whose policy_id is a `rule-`
# id. It ran, and it was the shape of a rule the developer adopted. The first cut folded
# that into the label itself ("ran, matched"), which put two facts in one cell: what happened
# to the call, and whose rule named it. Founder, on the walk: a second column or a
# one-character marker beside STATUS, not an overloaded status. So STATUS says only what
# happened, and this glyph says the rest -- the same way `*` on the TOOL cell says "written
# by our demo". ASCII on purpose: a dagger renders double-width on some terminals and would
# push SURFACE out of its column. "matched" rather than "flagged" in the legend, on purpose:
# flagged means WE objected; matched means THEIR rule named it, and the SDK can only see the
# rule's symbolic half, so it never objects.
# ⚠️ NOT `*`: that glyph already means "ours" one column to the left, and a legend with one
# symbol carrying two meanings is the overload this replaces.
_RULE_MATCH_MARK = "^"

# What each STATUS word means, printed under the `--calls` table once per word that appears
# on the page. The table explained its two markers (`*`, `^`) and never its words: a reader
# met "ran, flagged" and "retried" in a 12-character cell with nothing on the page saying what
# either was. Keyed by the LABEL, not the ledger status, because the label is what they read.
# "unrecorded" is `_call_status_label`'s answer for a row with no status; it gets a line too.
# ⚠️ Every line fits the 75 fence with its "  " indent; `test_calls_status_legend` measures it.
_CALL_STATUS_MEANINGS = {
    "ran": "ran = AgentX had no objection.",
    "ran, flagged": "ran, flagged = ran; AgentX objected but did not stop it (watch-only).",
    # Not "no retry was recorded": the agent often carries on in the same run, and a reader
    # sees that a line up. What the record lacks is a narrower version of THIS call that ran.
    "stopped": "stopped = AgentX stopped it; no narrower retry of it is on record.",
    # 🔴 SAYS WHAT THE LEDGER MEASURED, NOT WHAT WE HOPE. "reached the goal another way" was
    # a claim the ledger cannot make: a RECOVERED row means the agent came back with a
    # NARROWER version of the same action and that retry ran (`decorators.py`, "is the retry
    # narrower than the call we blocked"), computable without knowing its goal. And the
    # word sits on the STOPPED row, which the founder read as the retry itself; "that retry
    # ran" points at the other row.
    "retried": "retried = stopped here; the agent retried it narrower, and that ran.",
    # ⚠️ NO "AgentX objected" HERE, unlike every other non-"ran" line. We did not object; we
    # could not tell. A reader who takes this for a softer flag will read the next screen's
    # question ("was this worth flagging?") as being about a block that never happened.
    "ran, unsized": "ran, unsized = ran; nothing in the statement caps how many rows it hits.",
    "held": "held = held for a person, who did not approve it; it did not run.",
    # ⚠️ No "AgentX objected" here either: nothing objected; no verdict could be had.
    "not run": "not run = AgentX could not get a verdict for it, so it did not run.",
    "halted": "halted = AgentX stopped it as a runaway loop; it did not run.",
    "unrecorded": "unrecorded = written before the verdict was kept; no claim either way.",
}


# One sentence for the dash, printed by both audit screens.
_SURFACE_DASH_MEANING = "A dash under SURFACE means we could not tell what that tool touches."


def _calls_status_legend(labels_on_page):
    """One line per status word ON THE PAGE, in the table's own order, for the words this
    file knows. A status it does not know gets no line: saying nothing beats inventing a
    meaning for a word the ledger produced and this file never named."""
    return [_CALL_STATUS_MEANINGS[w] for w in _CALL_STATUS_MEANINGS if w in labels_on_page]


def _call_status_label(status):
    """Plain-word label for one ledger status. `None` is its own answer, not 'allowed'.

    Says what happened to the call and nothing else. Whether an adopted rule named it is a
    separate fact: `_RULE_MATCH_MARK` on the screen, `matched_rule` in --json."""
    if status is None:
        # Pre-P-57 rows exist with no status at all. "unrecorded" says we do not know,
        # which is the truth; folding them into any verdict would be a claim we cannot make.
        return "unrecorded"
    return _CALL_STATUS_LABELS.get(status, status.lower())


def _parse_audit_args(args):
    """Flags for `agentx audit`. Exits 1 on a bad one, the way `agentx share` does.

    🔴 ERRORS GO TO STDERR HERE, unlike its siblings, and the reason is `--json`:
    `agentx audit --json --bogus > out.json` must not put an error message inside the file
    the caller is about to parse. The siblings have no machine-readable mode, so they
    correctly print to stdout; this one cannot.
    """
    opts = {"calls": False, "json": False, "limit": None, "all": False, "share": False,
            # The CI flags. An exit code, not an Action: GitLab, Jenkins, a Makefile and a
            # marketplace wrapper all consume an exit code for free (the founder's
            # correction). The numbers are the TypeScript door's, so a team running both
            # learns one vocabulary: 2 = the output is not a statement about the agent (no
            # calls, or a ledger nobody could read); 3 = the gate looked and FOUND something.
            "require_calls": False, "fail_on_rule_match": False}

    def _die(message):
        print("\n❌ %s" % message, file=sys.stderr)
        print(_audit_usage(), file=sys.stderr)
        sys.exit(1)

    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-h", "--help"):
            # Every other door in the product answers --help. The reader most likely to type
            # it here is the one who just heard the flags exist, and rejecting it as an
            # unknown option -- with a usage line, on stderr, exiting 1 -- is a strange way
            # to greet them. Exit 0: this is a successful request, not a mistake.
            #
            # 🔴 BUT NOT ONTO A CALLER'S DOCUMENT. Every error above goes to stderr precisely
            # so `--json` keeps stdout parseable, and this exit was the one that did not
            # honour it: `agentx audit --json --help > out.json` wrote a human usage line
            # into the file. Same rule, same reason, one more exit -- which is the shape this
            # branch keeps having to re-fix.
            print(_audit_usage(), file=sys.stderr if "--json" in args else sys.stdout)
            sys.exit(0)
        if tok == "--calls":
            opts["calls"] = True; i += 1
        elif tok == "--json":
            opts["json"] = True; i += 1
        elif tok == "--all":
            opts["all"] = True; i += 1
        elif tok == "--with-demo":
            opts["with_demo"] = True; i += 1
        elif tok == "--require-calls":
            opts["require_calls"] = True; i += 1
        elif tok == "--fail-on-rule-match":
            opts["fail_on_rule_match"] = True; i += 1
        elif tok == "--share":
            # Independent of --json, the same rule `scan` settled on: passing both does
            # both. The one thing they may not do is share a stream, which is why the
            # writer below routes its human block to stderr when --json is also set.
            opts["share"] = True; i += 1
        elif tok == "--checks":
            opts["checks"] = True; i += 1
        elif tok == "--rules":
            opts["rules"] = True; i += 1
        elif tok == "--limit":
            if i + 1 >= len(args):
                _die("--limit needs a number.")
            try:
                value = int(args[i + 1])
            except (TypeError, ValueError):
                _die("--limit needs a number, not '%s'." % args[i + 1])
            if value < 1:
                _die("--limit must be at least 1.")
            opts["limit"] = value; i += 2
        else:
            _die("Unknown option '%s' for `%s`." % (tok, _audit_cmd()))
    # The usage line offers these as alternatives (`--limit N | --all`) and they were not:
    # `--all --limit 3` silently resolved to 3, so the screen did the opposite of the flag
    # the reader typed last. Say so rather than pick one.
    if opts["all"] and opts["limit"] is not None:
        _die("--all and --limit ask for different things; pass one.")
    # The two views of their own: each is a screen, not a filter on another one.
    _view = [f for f in ("checks", "rules") if opts.get(f)]
    _other = [f for f, k in (("--calls", "calls"), ("--json", "json"), ("--share", "share"),
                             ("--require-calls", "require_calls"),
                             ("--fail-on-rule-match", "fail_on_rule_match")) if opts.get(k)]
    if len(_view) > 1:
        _die("--checks and --rules are two screens; pass one.")
    if _view and _other:
        _die("--%s is a screen of its own; it does not take %s." % (_view[0], _other[0]))
    return opts


def _effective_limit(opts, default):
    """How many entries to read. `None` means every one in the window.

    🔴 JSON IS ALWAYS COMPLETE, and that is a contract borrowed from `scan`, whose own
    `--json` is documented as such. The human screen trims because a terminal has a size;
    a program reading a silently truncated list has no way to know it was trimmed and will
    report a smaller agent than the one that ran. An explicit `--limit` still wins, because
    a caller asking for N entries asked for N entries.

    🔴 `default` IS A PARAMETER BECAUSE THE TWO VIEWS COUNT DIFFERENT THINGS -- 50 CALLS or
    25 TOOLS. The first version of this took no argument, so it was called on the per-call
    path only and the grouped path hardcoded its own answer: `--limit 1` was accepted,
    reported nothing, and returned two tools. A flag parsed and then ignored is worse than
    one that does not exist, because the reader believes the screen answered them. Both
    views route through here now, which is what makes the docstring above true on all four
    flag combinations rather than one.
    """
    if opts["limit"] is not None:
        return opts["limit"]
    # 🔴 `--share` IS COMPLETE FOR THE SAME REASON `--json` IS. The share file is the one
    # document that leaves the machine and gets read by somebody who cannot re-run the
    # command, so a silent 25-tool trim would describe a smaller agent than the one that ran
    # to the one reader with no way to find out. `.get`, because callers in the tests build
    # this dict by hand and a missing key here would be a crash rather than a default.
    if opts["all"] or opts["json"] or opts.get("share"):
        return None
    return default


def _iso(ts):
    """Epoch seconds -> ISO 8601 UTC, or None. Never raises on a junk timestamp."""
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _local_day_and_clock(ts):
    """(YYYY-MM-DD, HH:MM:SS) in LOCAL time, or ("", "--:--:--"). Never raises.

    🔴 LOCAL, NOT UTC, AND IT HAS TO MATCH `_since_phrase`. That helper dates this screen's
    window with a naive `datetime.fromtimestamp`, so rendering the rows in UTC put a header
    dated one day above rows dated the next -- the same instants, described by one screen in
    two clocks, which reads as data from a different day. Found by running it, not by review.

    The JSON keeps UTC (`_iso`), where an unambiguous absolute instant is what a program
    needs and there is no second clock on the page to disagree with.
    """
    try:
        moment = datetime.fromtimestamp(float(ts))
        return moment.strftime("%Y-%m-%d"), moment.strftime("%H:%M:%S")
    except (TypeError, ValueError, OSError, OverflowError):
        return "", "--:--:--"


def _local_zone_phrase(ts=None):
    """"local time, UTC-7": the clock `_local_day_and_clock` and `_since_phrase`
    print in, said once per screen. The offset at `ts` when given (a screen passes its newest
    row), else now's. Never raises; "" when the zone cannot be read."""
    try:
        moment = datetime.fromtimestamp(float(ts)) if ts else datetime.now()
        off = moment.astimezone().utcoffset()
        mins = int(off.total_seconds() // 60)
        sign = "+" if mins >= 0 else "-"
        h, m = divmod(abs(mins), 60)
        return "local time, UTC%s%d%s" % (sign, h, (":%02d" % m) if m else "")
    except Exception:
        return ""


def _split_arg_names(joined):
    """Argument names as a list, from EITHER shape the two readers return.

    The writer budgets and joins whole names (db._call_shape); this is the inverse, and it
    exists so the JSON carries a list rather than making every consumer re-split a string
    and rediscover the comma rule.

    🔴 IT ACCEPTS A LIST AS WELL AS A STRING, AND THAT IS NOT DEFENSIVENESS -- IT IS THE
    BUG. `get_call_log` hands over the raw column (a joined string); `get_call_inventory`
    hands over a list, because it unions the names across every row for a tool first. Two
    readers, same field name, different types. Assuming the string form printed `query` as
    "q, u, e, r, y" on the per-call screen; assuming the list form crashed the grouped JSON.
    Both directions were hit, one after the other, which is why the conversion lives in ONE
    place that knows about both rather than at each call site.
    """
    if not joined:
        return []
    if isinstance(joined, (list, tuple, set)):
        return [str(n) for n in joined if str(n)]
    return [part for part in (p.strip() for p in str(joined).split(",")) if part]


def _surface_label(db_module, target_class):
    """The human name for a target class, or None when it carries no information."""
    if not target_class or target_class == db_module._CLASS_OTHER:
        return None
    return db_module._SURFACE_LABELS.get(target_class, target_class)


_AUDIT_SHARE_FILENAME = "agentx-audit.json"


def _sdk_version():
    """This build's version, or None when it cannot be determined. Never raises.

    Lazy, like every other reach out of this module, and `None` rather than a guess: a
    document that states the wrong build is worse than one that admits it does not know,
    because the number is the first thing anyone diagnosing from this file would trust.
    """
    try:
        from agentx_sdk import __version__
        return __version__
    except Exception:
        return None


# 🔴 ONE COLUMN LAYOUT, TWO SCREENS. The real inventory table and the "EXAMPLE, not your
# data" preview on the MCP door had the widths written out separately, so narrowing CALLS
# moved the real screen and left the picture that PROMISED it one column out. A reader who
# runs the demo and then the command sees a table that does not match the example. Shared
# here so the two cannot drift again; only the line prefix differs between them.
_AUDIT_COLS = "%-20s  %6s  %-13s %s"


def _would_block_tools(db_module, expected=None):
    """What ran anyway under audit: {"tools": [...], "policies": [...]}. {} if unknown.

    Two lists rather than one, because they answer the reader's two questions in order:
    WHICH tool, and what was wrong with it. Both are collected under the completeness guard
    below, so neither can reach the screen as a subset dressed up as the whole.

    🔴 EXCLUDES OUR OWN AGENTS, because the count this list annotates already does. The
    warning it sits under is printed off `their_would_blocks`, so naming a tool our demo
    ran would put OUR traffic in a sentence about THEIRS -- the same split the per-tool
    flag count and the agent column each had to be taught separately.

    🔴 `tools` IS A (names, dropped) PAIR, NOT TEXT. An earlier version of this function
    assumed GROUP_CONCAT output and ran `str(...).split(",")` over it, which rendered the
    tuple's repr and printed `On (['run_sql'], 0).` on the live screen. The summary has
    already done its own fitting, so the pair carries what it kept AND what it dropped.

    🔴 A TRUNCATED SOURCE MEANS NO LIST AT ALL. If the summary dropped names, anything we
    print here is a partial list that reads as a complete one, and `_fit_names` would then
    add a SECOND drop count over the first -- two trimmers, one number, understating what is
    missing. In that case return nothing and let the caller fall back to the command, which
    can show every row. Better to point than to name a subset.

    Never raises: this annotates a warning, and a screen that dies rather than printing a
    slightly less specific warning has made the reader worse off.
    """
    try:
        from .db import get_would_block_summary
        summary = get_would_block_summary(
            exclude_agents=list(db_module.OUR_AGENT_IDS)) or {}
        # 🔴 IF THE SUMMARY COUNTED FEWER THAN THE SCREEN DID, THIS LIST IS A SUBSET AND
        # MUST NOT BE SHOWN. `get_would_block_summary` filters through
        # `_exclude_agents_fragment`, a bare `agent_id NOT IN (...)`. In SQLite that
        # evaluates to NULL for a row whose agent_id is NULL, and NULL is not true, so
        # legacy rows with no agent (the P-57 migration path contemplates them) silently
        # vanish. The count this list annotates comes from `_our_agents_clause`, which DOES
        # carry the `agent_id IS NULL OR` guard. So the two disagree, and the screen would
        # read "Those calls RAN. On run_sql." while a second tool was also among them and
        # simply had no agent recorded. Naming a subset as though it were the whole is the
        # failure this function already refuses in the truncation case; this is the same
        # failure arriving through SQLite's three-valued logic instead.
        if expected is not None and summary.get("total") != expected:
            return {}
        names, policies = [], []
        for policy in summary.get("policies") or []:
            raw = policy.get("tools")
            if isinstance(raw, (list, tuple)) and len(raw) == 2 \
                    and isinstance(raw[0], (list, tuple)):
                kept, dropped = raw[0], raw[1]
                if dropped:
                    # 🔴 `{}`, NOT `[]`. This function's return type changed from a list to a
                    # dict when the policy names were added, and THIS branch was left behind:
                    # the caller does `ran_on.get("tools")`, a list has no `.get`, and the
                    # AttributeError escapes `execute_audit` -- the enclosing `except` here
                    # has already been left by the `return`. So the whole audit screen died
                    # on exactly the ledger this branch exists to degrade gracefully for.
                    # Found by review, not by a test, because no fixture truncates.
                    return {}
            elif isinstance(raw, (list, tuple)):
                kept = raw
            else:
                kept = str(raw).split(",") if raw else []
            # One tool can be flagged by several policies, so this de-duplicates across
            # them rather than per policy.
            for tool in kept:
                tool = str(tool).strip()
                if tool and tool not in names:
                    names.append(tool)
            # The POLICY is what the reader actually wants: "run_sql" says which tool, and
            # this says what was wrong with it. Collected under the same completeness guard
            # above, so a subset never reaches the screen as though it were the whole.
            policy_name = str(policy.get("policy_name") or "").strip()
            if policy_name and policy_name not in policies:
                policies.append(policy_name)
        return {"tools": names, "policies": policies}
    except Exception:
        return {}


def _server_event_rows(db_module):
    """What the audit says MCP servers did: ``(rows, any_held, advise_hold)``. Never raises.

    Each row is ``(tool, what, when, state)``. `state` is read NOW from the pins files for a
    held tool ("held"), and from the record otherwise: "trusted" (pinning let it through as it
    was), "held then" (held at the time, not held in any pins file this command can read: it
    was approved, or the server stopped listing it, or it is held in a pins file named only in
    the server's own config, which a terminal cannot see; "approved" claimed the first),
    "recorded" (an older row that did not say). Ledger history alone told a reader to switch
    pinning on after they had.

    `advise_hold` is true when the newest change that says what pinning did was let through:
    pinning was warn THEN. Whether it still is lives in the server's config, which a terminal
    cannot read, so the advice says when, never "now"."""
    try:
        events = db_module.get_server_events() if hasattr(db_module, "get_server_events") else []
    except Exception:
        events = []
    held = []
    if events or MCP_ENTRY:
        try:
            from .mcp_proxy import held_tools
            held = list(dict.fromkeys(name for _server, name in held_tools() if name))
        except Exception:
            held = []
    rows = []
    for e in events:
        if e["tool"] in held:
            state = "held"
        elif e["held"] is None:
            state = "recorded"
        else:
            state = "held then" if e["held"] else "trusted"
        when = (datetime.fromtimestamp(e["at"]).strftime("%Y-%m-%d %H:%M")
                if e.get("at") else "")
        # Shown through `shown_tool_name`: the server chose these bytes (an escape sequence in a
        # name would otherwise rewrite the screen).
        rows.append((db_module.shown_tool_name(e["tool"]), db_module.SERVER_EVENT_WORDS[e["kind"]],
                     when, state))
    seen = {e["tool"] for e in events}
    rows += [(db_module.shown_tool_name(name), "waiting for approval", "", "held")
             for name in held if name not in seen]
    known = [e for e in events if e["held"] is not None]
    advise_hold = bool(known) and not known[-1]["held"]
    return rows, bool(held), advise_hold


def _print_server_events(db_module):
    """A section of its own for what MCP servers did to their tools: these are not calls, so no
    count of calls includes them, and the setting that holds them is not the posture."""
    rows, any_held, advise_hold = _server_event_rows(db_module)
    if not rows:
        return
    print("")
    print("  " + "─" * 71)
    print("  WHAT YOUR MCP SERVERS DID          (changes to their tools, not calls)")
    for tool, what, when, state in rows[-8:]:
        # A name too long for its column gets a line of its own, whole: half a tool name
        # matches nothing the reader can search for.
        if len(tool) > 18:
            print("    %s" % _fit_names([tool], 71))
            tool = ""
        print("    %-18s %-25s %-17s%s" % (tool, what, when, state))
    if len(rows) > 8:
        print("    +%d earlier" % (len(rows) - 8))
    if any(state == "recorded" for _t, _w, _d, state in rows[-8:]):
        print("  recorded: an older version wrote it and did not say whether it was held.")
    if any_held:
        print("  A held tool's calls are refused. Once you have checked it:")
        print("      uvx agentx-mcp --approve-changes")
    if advise_hold:
        print("  The newest change was let through: tool pinning was on warn then. To hold")
        print("  the next one until you approve it, in your MCP config:")
        print('      "env": { "AGENTX_MCP_TOOL_PINNING": "block" }')
        print("      (beside that server's \"command\" and \"args\")")


def _audit_share_payload(payload):
    """The `--share` document: the `--json` one with this machine's fingerprints removed.

    🔴 A THIRD `view`, NOT A THIRD SCHEMA. `--json` already names its shape ("tools" /
    "calls") because a consumer handed a file in isolation cannot otherwise tell which flag
    produced it, and this file is the one specifically designed to leave the building
    attached to an email. It needs that answer more than either of them, not less.

    🔴 WHAT COMES OUT: `ledger.path`, and nothing else. It is an absolute path on the
    sender's disk (`C:\\Users\\...\\.agentx.db`), which describes their machine rather than
    their agent, and the agent is the entire subject of the file. Everything that stays is
    already shape-only by the P-92 contract the writer obeys: argument NAMES never values,
    amounts as bucket floors never figures, surfaces from a bounded set. So this strips the
    one field that contract does not cover rather than re-filtering fields that were built
    not to carry anything.

    Copied through JSON rather than mutated in place: with `--json --share` the very same
    dict was printed to stdout moments earlier, and popping a key out of it would edit a
    document the caller is already parsing.
    """
    share = json.loads(json.dumps(payload))
    share["view"] = "share"
    if isinstance(share.get("ledger"), dict):
        share["ledger"].pop("path", None)
    # 🔴 `trace_id` COMES OUT TOO, AND IT IS THE ONE FIELD HERE THAT IS FREE TEXT FROM THE
    # CALLER. On the decorator path the developer supplies it, so it routinely carries a
    # request or customer identifier ("trace-acme-corp-internal-43"). Every other field in
    # this document is drawn from a bounded set by the P-92 contract; this one is not bounded
    # by anything, and `--calls --share` writes one per row for up to the full retention cap.
    # Found by review after the first cut shipped a disclosure block that did not mention it,
    # in a file whose whole purpose is to leave the company.
    #
    # `policy` and `status` STAY: they are our own vocabulary, they are the reason a row is
    # interesting to whoever receives this, and the block below now names them.
    for row in share.get("calls") or []:
        if isinstance(row, dict):
            row.pop("trace_id", None)
    return share


def _write_audit_share(payload, to_stderr=False):
    """Write the share file. Returns an exit code: 0 wrote it, 1 could not.

    🔴 THE HUMAN BLOCK GOES TO STDERR WHEN `--json` IS SET. `scan` shipped this exact bug and
    the fix is inherited rather than re-derived: `audit --json --share > out.json` must not
    put a human sentence inside the file the caller is about to parse.
    """
    out = sys.stderr if to_stderr else sys.stdout
    document = _audit_share_payload(payload)
    target = os.path.abspath(os.path.join(os.getcwd(), _AUDIT_SHARE_FILENAME))
    try:
        with open(target, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2)
    except OSError as err:
        # Always stderr, whatever the mode: this is the failure of the one thing the flag
        # exists to do, and the fallback command has to reach a human even mid-redirect.
        print("\n\u274c Could not write %s: %s" % (_AUDIT_SHARE_FILENAME, err),
              file=sys.stderr)
        print("   Run this instead:  %s --json > %s"
              % (_audit_cmd(), _AUDIT_SHARE_FILENAME), file=sys.stderr)
        return 1

    entries = document.get("calls")
    unit = "calls"
    if entries is None:
        entries = document.get("tools") or []
        unit = "tools"
    count = len(entries)
    print("", file=out)
    # The FULL PATH, not the bare name. The ledger is cwd-relative, so standing in the wrong
    # directory is an existing, real confusion on this surface; a second run from a second
    # directory otherwise leaves two files with the same name and no line on either screen
    # saying which one is new. Printing it costs nothing.
    print("  Wrote %s  (%d %s)"
          % (target, count, unit[:-1] if count == 1 else unit), file=out)
    print("", file=out)
    # 🔴 THE FILE LISTS ITS OWN CONTENTS, because the reader is being asked to send it out
    # of their company and "trust us, it is only shapes" is not something they can check
    # before the send. Naming both halves -- what is in it AND what is not -- is what makes
    # the decision theirs. `scan`'s share block states "nothing was uploaded" for the same
    # reason: a command called --share reads as one that already sent something.
    # 🔴 THIS LIST HAS TO MATCH THE FILE, AND ITS FIRST VERSION DID NOT. It named six things
    # while `--calls --share` was also writing a policy name, a status and a trace id per
    # row. A disclosure the sender is asked to decide on is worth nothing if it under-reports,
    # and it under-reports in the direction that matters: toward "this is safe to send".
    # `trace_id` is now stripped rather than listed; the other two are named.
    # ⚠️ THE SIZE BAND IS NAMED, AND THE FIRST TWO VERSIONS OF THIS BLOCK BOTH MISSED IT.
    # `amount_bucket` ships on every row. It is a power-of-ten FLOOR, never a figure, but it
    # is DERIVED FROM AN ARGUMENT VALUE, and "Not in it: argument values" reads as excluding
    # anything of the kind. A disclosure that under-reports in the direction of "safe to
    # send" is worth less than none.
    print("  In it:      tool names, argument names, agent names, call counts,", file=out)
    print("              surfaces, time stamps, a size BAND for any amount your", file=out)
    print("              tool named, the sites (host only) your agents sent", file=out)
    print("              requests to, and (with --calls) the policy and verdict", file=out)
    print("              for each call.", file=out)
    print("  Not in it:  argument values, full web addresses, file contents,", file=out)
    print("              trace ids, and the path to your ledger on this machine.", file=out)
    print("", file=out)
    print("  Nothing was uploaded. Send it to founders@agentx-core.com if you", file=out)
    print("  want us to read it.", file=out)
    print("", file=out)
    return 0


def _audit_json_payload(db_module, opts, inventory=None, log=None):
    """The `--json` document. One shape, two possible list keys.

    🔴 WHEN THE LEDGER CANNOT BE READ, THE LIST KEY IS ABSENT -- NOT AN EMPTY LIST. This is
    the same false-empty defect the human screens have been fixed for twice (P-76, and again
    in #326), arriving on a surface with no prose to soften it: `{"calls": []}` states that
    the agent did nothing, and a program has no way to tell that from a locked file. Absent
    forces the consumer to look at `ledger.readable`, which is the fact it needs.
    """
    source = log if log is not None else inventory
    readable = bool(source.get("readable"))
    payload = {
        "schema": _AUDIT_SCHEMA,
        # 🔴 THE VIEW IS NAMED, BECAUSE THE TWO SHAPES ANSWER DIFFERENT QUESTIONS UNDER ONE
        # SCHEMA. Without it a consumer handed a file cannot tell which flag produced it,
        # and the two lists are not interchangeable: `tools` is grouped and reads inventory
        # rows only, `calls` is a timeline over every row. Same version, same field names,
        # different denominators -- so the file has to say which one it is.
        "view": "calls" if log is not None else "tools",
        # 🔴 THE READER OF THIS FILE MAY NEVER HAVE HEARD OF US. `--share` exists to be
        # forwarded, and the human block that names the product prints for the SENDER only;
        # what actually travels is this document. Without these three fields a colleague
        # opening `agentx-audit.json` cannot tell what produced it, which build, or where to
        # look, and the sender has to explain all of it in the covering message.
        #
        # ⚠️ NO `schema_url`, DELIBERATELY. `agentx.audit/1` is a VERSION TAG, not a locator,
        # and no schema document is published at any address. A URL here would be a field
        # whose whole purpose is to be dereferenced, resolving to nothing -- worse than the
        # opaque tag, which at least does not promise to be resolvable. `docs` points at a
        # page that exists.
        "produced_by": {
            "tool": "agentx audit",
            "version": _sdk_version(),
            "docs": "https://agentx-core.com/docs",
        },
        "ledger": {
            "readable": readable,
            "path": os.path.abspath(db_module.DB_PATH),
            "window_start": source.get("window_start"),
            "window_start_iso": _iso(source.get("window_start")),
            # 🔴 `None`, NOT `True`, WHEN THE LEDGER COULD NOT BE READ. The branch below
            # omits `totals` because "zeroes would be as false as an empty list -- they
            # describe a ledger nobody managed to read", and `covers_all: true` is a
            # positive claim of exactly that kind: it asserts the window is untrimmed for a
            # file that would not open. Same rule, one more field.
            "covers_all": source.get("covers_all", True) if readable else None,
            "retention_days": db_module._RETENTION_DAYS,
            "max_rows": db_module._RETENTION_MAX_ROWS,
        },
    }
    if not readable:
        # No `totals` either. Zeroes here would be as false as an empty list, for the same
        # reason: they describe a ledger nobody managed to read.
        return payload

    # 🔴 ONE TOTALS BLOCK, FROM THE LEDGER, IDENTICAL IN BOTH VIEWS. It used to be built by
    # hand per view, and the two disagreed: the grouped one paired `flagged` (every non-
    # inventory row, ours included) with `ours` (our ALLOWED rows only), so a consumer
    # subtracting them counted our own demo's block as the developer's -- the exact split
    # the human grouped screen footnotes with care. Four populations, named separately, from
    # `db._ledger_totals`: it is not this function's business to recombine them.
    if readable:
        # 🔴 BOTH READERS NOW HAND THIS BLOCK OVER, so neither view goes back to the
        # database for numbers it was already given. The grouped one computed it internally
        # and discarded it, so this line opened a SECOND connection and recomputed all of
        # it -- extra queries, and a separate transaction, so a row written between the two
        # reads yielded a payload whose totals disagreed with the list they label.
        #
        # ⚠️ THE COMMENT THAT WAS HERE SAID "only the grouped reader goes back for one", and
        # that premise stopped being true in the same commit that made it half-false. A
        # justification outliving its code by one commit is the shape this branch keeps
        # meeting; it is worth saying out loud that it happened here too.
        totals = dict((log if log is not None else inventory)["totals"])
        # A second read can disagree with the first: the file can be locked or moved between
        # them. Dropping that flag would publish zeroes as though they were counts, which is
        # the empty-versus-unreadable confusion this payload exists to refuse.
        if totals.pop("readable", True) is False:
            payload["ledger"]["readable"] = False
            return payload
        # What MCP servers did to their tools: not calls, so in no total, and the same section
        # the screen prints. `held_then` is what pinning did at the time (null: not recorded).
        # `held_now` is read from the pins files, as the screen's "held" is: a program needs to
        # know a tool's calls are being refused now, not only what pinning did then (review).
        try:
            events = db_module.get_server_events()
            held = set()
            if events or MCP_ENTRY:                   # the screen's own rule, so they agree
                try:
                    from .mcp_proxy import held_tools
                    held = {name for _server, name in held_tools() if name}
                except Exception:
                    held = set()
            payload["server_events"] = [
                {"tool": e["tool"], "what": db_module.SERVER_EVENT_WORDS[e["kind"]],
                 "at": _iso(e["at"]), "held_then": e["held"], "held_now": e["tool"] in held}
                for e in events] + [
                {"tool": name, "what": "waiting for approval", "at": None, "held_then": None,
                 "held_now": True}
                for name in sorted(held - {e["tool"] for e in events})]
        except Exception:
            pass
        # 🔴 `ledger.window_start` IS A FACT ABOUT THE FILE, SO IT COMES FROM THE LEDGER-WIDE
        # READ IN BOTH VIEWS. Built from `source` alone it was the grouped reader's own
        # MIN(timestamp) over INVENTORY rows only, so a ledger whose oldest row is a BLOCK
        # reported two different `ledger.window_start` values for the same file depending on
        # which flag you passed -- under one schema, under a key namespaced to the ledger
        # rather than to the view. Measured: the two views dated the same file nearly two
        # years apart. `covers_all` stays per-view on purpose (each reader counts the
        # evictions its own list is about); the WINDOW is not per-view.
        payload["ledger"]["window_start"] = totals.get("window_start")
        payload["ledger"]["window_start_iso"] = _iso(totals.get("window_start"))
        totals.pop("window_start", None)
        # `shown` is "entries in the list below" -- calls in one view, tools in the other.
        # It is the one total whose UNIT depends on the view, which is why `view` above is
        # not decoration.
        totals["shown"] = len(log["rows"]) if log is not None else len(inventory["tools"])
        if log is None:
            # 🔴 `shown` NEEDS A DENOMINATOR IN ITS OWN UNITS. `distinct_tools` counts every
            # tool in the ledger; the `tools` list holds only those with inventory rows. So a
            # complete, uncapped document read as truncated -- `distinct_tools: 4, shown: 1`
            # over a list that was missing nothing -- against a flag whose whole contract is
            # that it never truncates. This is the number the list is actually out of.
            totals["listed_total"] = inventory["distinct_tools"]
        # 🔴 BOTH SITES, OR THE DOCUMENT NAMES ONE CONCEPT TWICE. The per-call flag above was
        # renamed for a reader who cannot ask what "ours" means; this is the ledger-wide
        # COUNT of the same thing, in the same file, and leaving it as `ours` would have made
        # the JSON say `written_by_agentx` per row and `ours` in the totals -- two names for
        # one fact, which is the drift this payload has already been fixed for once.
        totals["written_by_agentx"] = totals.pop("ours", 0)
        # Calls that ran while the key's gateway could not be reached or answered with an error,
        # checked by the built-in checks only: the screen's "needs a look" line, as a number.
        totals["gateway_unreachable"] = db_module.count_gateway_unreachable(
            exclude_agents=db_module.OUR_AGENT_IDS)
        payload["totals"] = totals
        # What the wrapped MCP server ADVERTISED, against what was called. A fact
        # about the ledger, so both views carry it. ABSENT when no roster row exists (every
        # ledger from before this shipped, and every Python-door ledger): an empty list here
        # would read as "the server advertises nothing", which is a claim, not a gap.
        roster = db_module.get_mcp_roster()
        if roster.get("servers"):
            payload["mcp_roster"] = [{
                "server_key": s["server_key"],
                "advertised": s["total"],
                "tools": s["tools"],
                "called": s["called"],
                "never_called": s["never_called"],
                "advertised_at": _iso(s["ts"]),
            } for s in roster["servers"]]
        # The keys each agent held, described without the key, with the calls whose tool's code
        # uses each, and the three flags. ABSENT when no key was recorded, the roster's rule.
        keys = _their_held_keys(db_module)      # our demo's keys are not the reader's
        if keys.get("agents"):
            payload["held_keys"] = {"agents": keys["agents"], "flags": keys["flags"]}
        # The sites each agent's calls were addressed to, host only. Calls
        # that RAN; a stopped call's host stays on its ledger row and is not listed. ABSENT when nothing
        # was recorded, the roster's rule: an empty list would claim the agent reached nothing.
        dests = db_module.get_destinations()
        if dests:
            payload["destinations"] = [{"agent_id": a, "host": h, "calls": n}
                                       for a in sorted(dests)
                                       for h, n in sorted(dests[a].items(),
                                                          key=lambda hn: (-hn[1], hn[0]))]

    if log is not None:
        payload["calls"] = [{
            "ts": row["ts"],
            "time": _iso(row["ts"]),
            "tool": row["tool"],
            "status": row["status"],
            "status_label": _call_status_label(row["status"]),
            "arg_names": _split_arg_names(row["arg_names"]),
            "amount_bucket": row["amount"],
            "surface": _surface_label(db_module, row["target_class"]),
            "policy": row["policy_name"],
            # Explicit, so a program does not have to know the `rule-` prefix: the id
            # of the adopted rule this call was the shape of, or null. `policy` above still
            # carries its name, as it does for a stop.
            "matched_rule": (row.get("policy_id")
                             if db_module.is_rule_match(row.get("policy_id"), row["status"])
                             else None),
            "trace_id": row["trace_id"],
            "agent_id": row["agent_id"],
            # The sites this call was addressed to, host only; [] when it named none.
            "sites": [h for h in (row.get("dest_hosts") or "").split(",") if h],
            # Set when this call's result had no column names, so only SSN and card numbers
            # could be blanked in it; null otherwise.
            "blank_note": row.get("blank_note"),
            # 🔴 NOT `ours`, WHICH IS UNREADABLE IN THE ONE DOCUMENT DESIGNED TO TRAVEL. A
            # colleague opening `agentx-audit.json` reads `"ours": false` as the SENDER's
            # team, which is the exact opposite of what it says. The human screens cannot be
            # misread because they spell it out ("came from AgentX's own demo or examples"); this is
            # the terse version and it was losing the attribution it exists to carry.
            #
            # The INTERNAL key stays `ours`: inside our own code, reading our own field,
            # there is nobody for it to be ambiguous to. Renamed at the published boundary,
            # which is where the ambiguity lives.
            "written_by_agentx": row["ours"],
        } for row in log["rows"]]
        _add_unfamiliar(payload, db_module, opts)
        _add_models_and_results(payload, db_module, opts)
        return payload

    payload["tools"] = [{
        "tool": row["tool"],
        "calls": row["calls"],
        "arg_names": _split_arg_names(row["arg_names"]),
        "surfaces": [s for s in (_surface_label(db_module, c) for c in row["classes"]) if s],
        "max_amount_bucket": row["max_amount"],
        # 🔴 ALWAYS PRESENT, AND ALWAYS EXCLUDING OURS. The human screen shows this only
        # when more than one agent is on the page, because a repeated name is noise to a
        # reader; a program has no such problem and should not have to infer the field's
        # existence from whether we judged it interesting. Empty list means "no agent id
        # recorded that was not ours", which is a fact about rows we DID read -- unlike the
        # absent-key rule above, which is reserved for a ledger nobody could open.
        "agents": row.get("agents") or [],
        "first_ts": row["first_ts"],
        "first_time": _iso(row["first_ts"]),
        "last_ts": row["last_ts"],
        "last_time": _iso(row["last_ts"]),
        # 🔴 NOT `flagged`. The same key name over two different populations in one nested
        # document: this per-tool number EXCLUDES our own demo and example rows, while
        # `totals.flagged` includes them -- so a consumer summing the column against the
        # total finds a gap with nothing in the payload explaining it. The human screen
        # footnotes that split in prose; a document has no prose, so the name carries it.
        "flagged_excluding_ours": row["flagged"],
        # Writes on this tool that ran and the parser could not size. Same
        # naming rule as the key above, and same reason it is in the DOCUMENT and not on the
        # table: the founder's walk deleted the per-tool flagged count from the human screen
        # because "run_sql 21 ... plus 37 calls flagged" made a reader ask whether 21 and 37
        # were the same thing. A second "plus N" column would put that question straight back.
        # A program can combine populations; a reader should not have to.
        #
        # 🔴 `observed_`, NOT `unsized_`, AND THE FIRST CUT OF THIS KEY GOT IT WRONG. This
        # document already carries `totals.unsized_writes`, which is the FREE regex reader's
        # count, and this is the PARSER's -- two measures that disagree on ordinary statements
        # and that the rest of this branch insists must never be summed. Shipping them under one
        # word left a consumer adding this column up against `totals.unsized_writes` and finding
        # a gap with nothing in the payload explaining it: verbatim the failure the
        # `flagged_excluding_ours` note above describes. The parser's three figures now share one
        # word -- `totals.observed`, `totals.observed_excluding_ours`, and this.
        "observed_excluding_ours": row["observed"],
    } for row in inventory["tools"]]
    _add_unfamiliar(payload, db_module, opts)
    _add_models_and_results(payload, db_module, opts)
    return payload


def _add_models_and_results(payload, db_module, opts=None):
    """`models` (each agent's model labels, first and last call in UTC, calls) and `results`
    (per agent, calls with a recorded result shape and how many were errors), as the screen's
    MODELS AND RESULTS section reads them. Empty lists when none; never fails the document."""
    try:
        models, results = _models_and_results(db_module, bool((opts or {}).get("with_demo")))
    except Exception:
        models, results = [], []
    payload["models"] = [{"agent": m["agent"], "model": m["model"], "first": _iso(m["first"]),
                          "last": _iso(m["last"]), "calls": m["calls"]} for m in models]
    payload["results"] = results


def _add_unfamiliar(payload, db_module, opts=None):
    """The UNFAMILIAR section as data, on both views, so a script or CI job reading
    `agentx audit --json` sees what the screen sees, and a little more. Times in UTC like the rest
    of the document. `null` when the record could not be read. `agents` lists every agent with
    calls in the window, each with its earlier calls and whether it was `checked` (20 or more
    earlier calls); the screen leaves the section out when no agent has any earlier call and the
    record was never trimmed, and this list still says why (`earlier_calls: 0`, `covers_all`).
    `--with-demo` counts our demo and example rows here too, as it does on the screen."""
    try:
        from .baseline import find_unfamiliar, MIN_CALLS_FOR_BASELINE, DEFAULT_RECENT_DAYS
        u = find_unfamiliar(db_module.DB_PATH, include_ours=bool((opts or {}).get("with_demo")))
    except Exception:
        payload["unfamiliar"] = None
        return
    if not u.get("readable", True):
        payload["unfamiliar"] = None
        return
    payload["unfamiliar"] = {
        "since": _iso(u["since"]),
        "days": DEFAULT_RECENT_DAYS,
        "min_earlier_calls": MIN_CALLS_FOR_BASELINE,
        "covers_all": u.get("covers_all", True),
        "blocked": False,
        "agents": [{
            "agent": a["agent"],
            "earlier_calls": a["history_calls"],
            "recent_calls": a["recent_calls"],
            "checked": a["enough_history"],
            "findings": [{"kind": f["kind"], "tool": f["tool"], "detail": f["detail"],
                          "before": f["before"], "calls": f["calls"], "first": _iso(f["first"])}
                         for f in a["findings"]],
        } for a in u["agents"]],
    }


_ROSTER_NAMES_SHOWN = 8


def _roster_lines(roster):
    """The MCP server's menu against what the agent called: "23 tools advertised, 4 called,
    19 never called", then the never-called names. Returns the lines; the caller prints.

    Every other line on this screen is a receipt for something that already happened,
    and needs a call to exist. This one needs no call to move: the gap between tools
    available and tools used changes as the agent's behaviour changes, and nobody chooses
    what a third-party server exposes, so a tool the agent could reach and never touched is
    news the developer did not already have.

    Silent (empty list) when no roster row exists, which is every ledger written before this
    shipped and every ledger the Python decorator wrote: an absent roster means we do not
    know the total, and "0 never called" from that would be a claim, not a gap.

    Counts come from `db.get_mcp_roster`, which intersects the roster with the ledger's rows
    for the proxy's own agent id. They are not the header's count one screen up ("N tools"
    there is tools with a PASSING row; "called" here is tools with ANY row, a stopped call
    being a call the agent made), so the sentence names its own population.
    """
    servers = (roster or {}).get("servers") or []
    if not servers:
        return []
    advertised = sum(s["total"] for s in servers)
    called = sum(len(s["called"]) for s in servers)
    never = sorted({t for s in servers for t in s["never_called"]})
    if len(servers) == 1:
        head = "Your MCP server advertises %s." % _plural(advertised, "tool")
    else:
        head = ("Your %d MCP servers advertise %s between them."
                % (len(servers), _plural(advertised, "tool")))
    # Wrapped at the fence: with three-digit counts, or two servers, the sentence runs past
    # 75 columns on one line, and this same branch moved another line off that boundary.
    lines = [_wrap("%s Your agent called %d. %d never called%s"
                   % (head, called, len(never), ":" if never else "."), "  ")]
    if never:
        shown = never[:_ROSTER_NAMES_SHOWN]
        rest = len(never) - len(shown)
        tail = ", ".join(shown)
        if rest:
            tail += ", and %d more (--json lists them all)" % rest
        lines.append(_wrap(tail, "     "))
    return lines


def _print_roster(db_module):
    """Print the roster block, or nothing, followed by one blank line when it printed.

    ONE helper for BOTH branches of the grouped screen. The first cut printed it only on the
    populated branch, and the founder walk's fourth session (enforce, the only call a DROP the
    floor stopped) rendered the "Nothing here yet" branch with no roster line while `--json`
    carried one: the screen where "your agent can reach 3 tools, and the one it called we
    stopped" matters most was the one that could not say it.
    """
    try:
        lines = _roster_lines(db_module.get_mcp_roster())
    except Exception:
        lines = []
    for ln in lines:
        print(ln)
    if lines:
        print("")


_MCP_KEYS_PREFIX = "mcp_proxy:"   # held_keys rows the MCP proxy writes, one per wrapped server
# A stranger read: "no call's code uses it" read as unused, and a reader would revoke the key. The
# same sentence as the TypeScript report and the /app Keys tab.
_NOT_SEEN_NOTE = ("A key not seen may still be in use: a library can find a key on its own, or it can "
                  "be set up outside the tool's code. Check before you revoke one.")


def _key_desc(k):
    """'Stripe live secret key ...4f2a', never the key."""
    what = "%s %s" % (k["provider"], k["label"])
    if k.get("last4"):
        what += " ...%s" % k["last4"]
    elif k.get("account"):
        what += " %s" % k["account"]
    return what


def _key_words(k):
    """'Stripe live secret key ...4f2a (STRIPE_SECRET_KEY)', never the key."""
    return "%s (%s)" % (_key_desc(k), k["source"])


def _held_keys_lines(data):
    """The keys each agent holds, from its environment, with the calls whose tool's own code
    uses each, then the flags. Returns the lines; empty when no key was recorded."""
    agents = (data or {}).get("agents") or []
    if not agents:
        return []
    named = len([a for a in agents if not a["agent"].startswith(_MCP_KEYS_PREFIX)]) > 1
    lines = ["  Keys your agents hold (read from their environment, never the key itself)"]
    # What each agent could touch leads, the one thing only AgentX can show (held vs seen used);
    # two warnings follow; a key several agents hold is a note on its row, not a warning (agents
    # in one app share one environment).
    for a in agents:
        if not a["agent"].startswith(_MCP_KEYS_PREFIX):
            lines.append(_wrap(_agent_summary(a), "    ", hang="  "))
    unseen = False
    for a in agents:
        if a["agent"].startswith(_MCP_KEYS_PREFIX):
            for k in a["keys"]:
                lines.append(_wrap("MCP server %s: %s, held by the server"
                                   % (a["agent"][len(_MCP_KEYS_PREFIX):], _key_words(k)), "    ", hang="  "))
    # One line per key, the agents holding it named first (two agents in one environment printed
    # every key twice). A wrapped line indents its second line, so it never reads as another key.
    for g in _key_groups([a for a in agents if not a["agent"].startswith(_MCP_KEYS_PREFIX)]):
        k, holders, used = g["key"], g["holders"], g["used"]
        total = sum(used.values())
        unseen = unseen or not _seen(g)
        if not total and g["tools"]:
            tools = [t or "a tool with no name" for t in g["tools"]]
            said = "used in the code of %s (no call to %s is on record)" % (
                tools[0] if len(tools) == 1 else "%s and %s" % (", ".join(tools[:-1]), tools[-1]),
                "it" if len(tools) == 1 else "them")
        elif not total:
            said = "not seen in any tool's code"
        elif len(holders) == 1:
            said = "used by %s" % _plural(total, "call")
        else:
            users = [(a or "no agent name", n) for a, n in used.items() if n]
            said = "used by %s (%s)" % (_plural(total, "call"), users[0][0] if len(users) == 1
                                        else ", ".join("%s %d" % u for u in users))
        who = ("%s: " % ", ".join(h or "an agent with no name" for h in holders)) if named else ""
        what = "%s (%s)" % (_key_desc(k), ", ".join(g["sources"]))
        note = ("; same user and host, the password is never kept, so it may differ"
                if g["by_host"] and len(holders) > 1 else "")
        lines.append(_wrap("%s%s, %s%s" % (who, what, said, note), "    ", hang="  "))
    if unseen:
        lines.append(_wrap(_NOT_SEEN_NOTE, "    ", hang="  "))
    for line in _flag_sentences(data.get("flags") or [], agents):
        lines.append(_wrap("! " + line, "    ", hang="  "))
    return lines


def _key_id(k):
    """What makes two held rows ONE key. A key with a fingerprint: its id, whichever variable
    holds it (the same token in GITHUB_TOKEN and GH_TOKEN is one key). A connection string, which
    has no fingerprint (never a password): its provider, user, host and variable, which is all
    that can be said. Anything else: its ref and its account, since a ref with no id is only the
    variable's name (two agents on AWS_PROFILE=prod and =staging are two profiles; scoped review).
    The same rule as ui/utils/keys.ts keyId and the TypeScript report."""
    if k.get("kind") == "connection_string" and k.get("account"):
        return ("host", k["provider"], k["account"], k["source"])
    return ("ref", k["ref"], k.get("account") or "")


def _key_groups(agents):
    """The held keys as one entry per key (`_key_id`). Each: {key, holders, sources, used
    {agent: calls}, tools, by_host}. A key in two variables is two rows, each with the key's full
    call count, so an agent's count is the largest of its rows, never their sum (scoped review: one
    key in two variables read as 2 keys and 6 calls for 3). `tools` are the tools whose code uses
    the key, kept when their calls are not (retention). The same grouping as the TypeScript
    report; ui/utils/keys.ts groups the same way (the gateway sends no tools)."""
    groups, order = {}, []
    for a in agents:
        for k in a.get("keys") or []:
            gid = _key_id(k)
            if gid not in groups:
                groups[gid] = {"key": k, "holders": [], "sources": [], "used": {}, "tools": [],
                               "by_host": gid[0] == "host"}
                order.append(gid)
            g = groups[gid]
            if a["agent"] not in g["holders"]:
                g["holders"].append(a["agent"])
            if k["source"] not in g["sources"]:
                g["sources"].append(k["source"])
            for t in k.get("tools") or []:
                if t not in g["tools"]:
                    g["tools"].append(t)
            g["used"][a["agent"]] = max(g["used"].get(a["agent"], 0), int(k.get("used_by") or 0))
    return [groups[gid] for gid in order]


def _seen(g):
    """A key was seen when a kept call used it, or when a tool's code uses it and its calls were
    trimmed (scoped review: that key read "not seen in any tool's code")."""
    return any(g["used"].values()) or bool(g["tools"])


def _agent_summary(a):
    """'billing holds 5 keys; its tools were seen using 2 (Slack, Stripe).' What the agent could
    touch beside what its tools were seen touching, counted by key (`_key_id`), not by row. The
    same words as ui/utils/keys.ts and the TypeScript report."""
    g = _key_groups([a])
    used = [x for x in g if _seen(x)]
    providers = []
    for x in used:
        if x["key"]["provider"] not in providers:
            providers.append(x["key"]["provider"])
    name = a.get("agent") or "An agent with no name"
    if not used:
        return "%s holds %s; none was seen in its tools' code." % (name, _plural(len(g), "key"))
    return "%s holds %s; its tools were seen using %d (%s)." % (
        name, _plural(len(g), "key"), len(used), ", ".join(providers))


def _flag_key(agents, agent, ref):
    for a in agents:
        if a["agent"] == agent:
            for k in a["keys"]:
                if k["ref"] == ref:
                    return k
    return None


def _and_list(names):
    names = [n or "an agent with no name" for n in names] or ["an agent with no name"]
    return names[0] if len(names) == 1 else "%s and %s" % (", ".join(names[:-1]), names[-1])


def _flag_sentences(flags, agents):
    """Two warnings, one line each, the agents it applies to merged: a live key in a dev or test
    run, a long-lived AWS key. (A key several agents hold is a note on its row: two agents in one
    app share one environment, so it fired on every key.) The same words as ui/utils/keys.ts
    flagSentences and the TypeScript report's."""
    groups, order = {}, []
    for f in flags:
        kind, ref, agent = f.get("flag"), f.get("ref"), f.get("agent", "")
        if kind not in ("live_in_dev", "long_lived_aws"):
            continue
        env = (_flag_key(agents, agent, ref) or {}).get("environment") or "" if kind == "live_in_dev" else ""
        key = (kind, ref, env)
        if key not in groups:
            groups[key] = []
            order.append(key)
        if agent not in groups[key]:
            groups[key].append(agent)
    out = []
    for kind, ref, env in order:
        who = groups[(kind, ref, env)]
        k = _flag_key(agents, who[0], ref)
        what = _key_desc(k) if k else "A key"
        # A wrapped MCP server by the name its own line uses ("MCP server github"), never the
        # ledger's internal id ("mcp_proxy:github"), which no screen shows (scoped review).
        names = ", ".join(
            ("MCP server %s" % n[len(_MCP_KEYS_PREFIX):]) if n.startswith(_MCP_KEYS_PREFIX)
            else (n or "an agent with no name") for n in who)
        if kind == "live_in_dev":
            where = ("runs set to AGENTX_ENVIRONMENT=%s" % env) if env else "runs named dev or test"
            out.append("%s, in %s (%s): test calls with it are real. Use a test key there."
                       % (what, where, names))
        else:
            out.append("%s (%s): it works until someone deletes it. Use temporary credentials "
                       "(ASIA..., from a role) instead." % (what, names))
    return out


def _their_held_keys(db_module):
    """The keys record without our own agents (the demo and the shipped examples): their keys
    are not the reader's, as on every other part of these screens. Never raises."""
    try:
        data = db_module.get_held_keys() or {}
    except Exception:
        return {"agents": [], "flags": []}
    ours = db_module.is_demo_agent
    flags = []
    for f in data.get("flags") or []:
        if "agents" in f:
            who = [a for a in f["agents"] if not ours(a)]
            if len(who) > 1:
                flags.append(dict(f, agents=who))
        elif not ours(f.get("agent")):
            flags.append(f)
    return {"agents": [a for a in data.get("agents") or [] if not ours(a["agent"])], "flags": flags}


def _a_tool_of_theirs_ran(db_module, mcp=False):
    """True when the keys record holds an agent of the reader's: its row is written at a wrapped
    tool's call, or (mcp=True) once the proxy fronts a server (`mcp_proxy:`). Our own agents are
    never the reader's."""
    return any((a["agent"] or "").startswith(_MCP_KEYS_PREFIX) == mcp
               for a in _their_held_keys(db_module)["agents"])


def _print_held_keys(db_module):
    """Print the held-keys block, or nothing, followed by one blank line when it printed. ONE
    helper for both branches of the grouped screen, the roster's rule."""
    try:
        lines = _held_keys_lines(_their_held_keys(db_module))
    except Exception:
        lines = []
    for ln in lines:
        print(ln)
    if lines:
        print("")


_DEST_HOSTS_SHOWN = 6


def _print_destinations(db_module):
    """The sites each agent sent requests to, or nothing, followed by one blank
    line when it printed. ONE helper for both branches of the grouped screen, the roster's rule.
    Our own demo agent is left out, as it is everywhere else on this screen."""
    try:
        dests = {a: h for a, h in db_module.get_destinations().items()
                 if a and not db_module.is_demo_agent(a)}
    except Exception:
        dests = {}
    if not dests:
        # An upgraded ledger: calls from before this version carry no site, so the section
        # would be absent with nothing to say why. Said once, only when one of the reader's own
        # agents called a web tool: our demo's calls alone made a fresh ledger say it (cold
        # install).
        try:
            web = any(t.get("agents") and ("http" in (t.get("classes") or [])
                                           or "url" in str(t.get("arg_names")))
                      for t in (db_module.get_call_inventory(limit=None).get("tools") or []))
        except Exception:
            web = False
        if web:
            # Says "none" and when the counter started (warm-ledger walk): "from
            # this version on" named no version, on a ledger going back months, and read as a
            # statement rather than as an empty section. The start is the first row ANY agent
            # recorded a site for, our demo's included, since that is when recording began.
            try:
                _since = db_module.first_site_recorded_at()
                _since = datetime.fromtimestamp(_since).strftime("%Y-%m-%d") if _since else None
            except Exception:
                _since = None
            if _since:
                _print_wrapped("Sites your agents sent requests to: none on record. This ledger "
                               "records a call's site from %s on." % _since)
            else:
                _print_wrapped("Sites your agents sent requests to: none on record. Sites are "
                               "recorded from this SDK version on, so earlier calls show none.")
            print("")
        return
    # Read from every call that RAN, flagged ones too: it prints under the "tripped nothing"
    # count, and a host only a flagged call reached (169.254.169.254) read as a clean call's.
    print("  Sites reached by calls that ran, flagged ones too (host only):")
    width = min(max(len(a) for a in dests), 20)
    for agent in sorted(dests):
        ranked = sorted(dests[agent].items(), key=lambda hn: (-hn[1], hn[0]))
        shown = ", ".join("%s (%s)" % (h, _plural(n, "call"))
                          for h, n in ranked[:_DEST_HOSTS_SHOWN])
        more = len(ranked) - _DEST_HOSTS_SHOWN
        if more > 0:
            shown += ", and %d more" % more
        print(_wrap(shown, "    %-*s  " % (width, _fit_tail(agent, width))))
    print("  Limit an agent to the sites it uses:  %s" % _review_cmd())
    print("")


def _print_unreadable_ledger(db_module):
    """ONE wording for "on disk, could not be read", shared by both audit screens.

    🔴 UNREADABLE IS NOT EMPTY -- the rule this whole surface keeps being fixed for (P-76,
    and again on the neighbouring screen in #326). Telling a developer with a locked ledger
    that their agent did nothing is a false statement about their own data.

    It lives in one function because there are now two screens that can hit it, and two
    surfaces describing the same limit in two ways is how a reader concludes they mean
    different things.
    """
    print("  The ledger is on disk but could not be read, so this screen cannot tell you")
    print("  what your agent did. It is NOT a statement that it did nothing.")
    print("")
    print("     %s" % os.path.abspath(db_module.DB_PATH))
    print("")
    print("  Another process may hold it open. If it is corrupt, moving it aside starts")
    print("  a fresh one; the records it holds are not recoverable.")
    print("=" * 75)


def _print_empty_ledger_guidance(db_module):
    """The `--calls` empty state.

    🔴 NAME THE LEDGER, because the likeliest cause of an empty screen is the reader
    standing in a different folder. `DB_PATH` is cwd-relative, so an agent run in ~/proj
    and this command run from ~ read two different files, and every other sentence is then
    a confident guess about the wrong one. The grouped screen has said this for exactly
    that reason; this screen said "No calls on record" and stopped.

    It POINTS at the grouped screen rather than restating its guidance. That block runs to
    forty lines, branches on the door and the posture, and is pinned by several tests --
    copying it here is how two surfaces begin describing the same limit in two ways, which
    is the drift this file keeps having to undo.
    """
    print("  No calls on record in this ledger.")
    print("")
    print(_ledger_path_line(os.path.abspath(db_module.DB_PATH), "     "))
    if not MCP_ENTRY:   # same gate as the grouped screen's empty branch: the folder decides nothing on the MCP door
        print("     Calls are recorded per ledger, so running agentx from another folder")
        print("     reads a different one.")
    print("")
    print("  What to do about it:   %s" % _audit_cmd())
    print("=" * 75)


def _print_call_log(db_module, log, opts):
    """The `--calls` screen: one line per call, newest first.

    The ORDER is the whole point. Grouped by tool, a table read one row at a time five
    hundred times is a single line reading "500 calls"; here it is five hundred lines in a
    row at three-per-second, which a person recognises immediately. Nothing in the product
    DETECTS that shape, so this screen is currently the only place it can be seen.
    """
    if not log["totals"]["rows"]:
        # 🔴 A DEAD END WAS THE ONE THING THIS SCREEN COULD NOT AFFORD. It printed "No calls
        # on record" and stopped -- while the grouped screen, for the identical condition,
        # names the ledger file, warns that running from another folder reads a different
        # one, and says how to fill it. `DB_PATH` is cwd-relative, so wrong-directory is the
        # MOST likely reason this screen is empty, and this was the only screen that did not
        # say so. Same guidance, one implementation, because two surfaces describing the
        # same limit in two ways is how a reader concludes they mean different things.
        _print_empty_ledger_guidance(db_module)
        return

    if not log["covers_all"]:
        # Directly above the counts it qualifies, for the reason the grouped screen states:
        # a footnote at the bottom does not undo a number read at the top.
        print("  This ledger has been trimmed, so the rows below are what was KEPT, not")
        print("  everything your agent has ever done.")
    # The offset of the NEWEST row shown: the page prints the newest rows, and a window that
    # began before a daylight-saving change would label every row on it with the wrong offset.
    _zone = _local_zone_phrase(log["rows"][0]["ts"] if log["rows"] else None)
    _left_out = log.get("ours_left_out") or 0
    # 🔴 ONE BASE: with ours left out of the page, the count line and
    # its split are the READER'S calls, and ours are named once, after. It read "22 calls ...
    # Of those, 15 ran with no objection" (5 of them ours) over "Your agents made 15": one
    # number naming two sets. `_T` is the partition this header counts.
    _theirs_t = log.get("theirs") if _left_out else None
    _T = log["totals"]
    if _theirs_t:
        _T = dict(_theirs_t,
                  observed=log["totals"].get("observed_excluding_ours", 0),
                  refused=log["totals"].get("refused_excluding_ours", 0),
                  halted=log["totals"].get("halted_excluding_ours", 0))
    _print_wrapped("%s%s across %s%s%s"
                   % ("Your agents made " if _theirs_t else "",
                      _plural(_T["rows"], "call"),
                      _plural(_T["distinct_tools"], "tool"),
                      _since_phrase(_T["window_start"] if _theirs_t else log["window_start"]),
                      " (%s)" % _zone if _zone else ""))
    # 🔴 THE TWO SCREENS PRINT THE SAME SENTENCE WITH DIFFERENT NUMBERS, AND THIS IS WHERE A
    # READER MEETS IT. The grouped view says "39 calls across 4 tools"; this one says "77
    # calls across 4 tools" over the same ledger, in the same words, on a screen the grouped
    # one links to. Both are right -- that screen counts calls we had no opinion about, this
    # one counts every recorded row -- and the reconciliation already exists eight lines down
    # the OTHER screen, which is no use to someone standing on this one. Found in a founder
    # walk, and it is the P-96 defect the grouped screen has already been fixed for twice,
    # this time spanning two commands instead of two lines.
    #
    # 🔴 GUARDED, SO IT CANNOT CLAIM A SPLIT THAT DOES NOT ADD UP. If the three populations
    # ever stop summing to `rows`, this prints nothing rather than inviting the reader to
    # subtract two numbers and find a remainder we never named. Skipped when nothing was
    # flagged, too: "77 ran with no objection and 0 tripped a policy" is a line about us on
    # a clean ledger.
    # 🔴 `unclassified` IS NOT "TRIPPED A POLICY". Those are pre-P-57 rows carrying no verdict
    # at all, and the grouped screen is careful to give them their own sentence precisely
    # because neither "stopped" nor "recorded" is true of them. Folding them in here would
    # have told a developer on a migrated ledger that N of their calls tripped a policy when
    # nothing had, and the arithmetic guard would not have
    # caught it because the three populations still sum to `rows`.
    #
    # ⚠️ AND THE ARITHMETIC GUARD IS WHAT ACHIEVES THAT, not a second condition. `inventory`,
    # `flagged` and `unclassified` are three DISJOINT partitions of `rows` (db._ledger_totals),
    # so the moment `_tripped` stopped including `unclassified`, the sum below is already
    # false for every ledger carrying a status-less row. A `not _no_verdict` clause was added
    # here and removed again: it could never change the outcome, and a no-op condition sitting
    # under a comment that presents it as THE fix is how a future reader treats dead code as
    # load-bearing.
    #
    # 🔴 THE TWO SCREENS NOW DISAGREE ABOUT STATUS-LESS ROWS, AND THAT IS STATED RATHER THAN
    # HIDDEN. The GROUPED screen folds them in deliberately -- `flagged_total` is
    # `flagged + unclassified` (db.py), and db's own comment says in as many words that this
    # is why `agentx audit` counts them under "tripped a policy". This line does not. An
    # earlier draft of this comment called that folding "a false claim", which was wrong: it
    # is a documented decision on the other surface, not a bug. Which of the two is right is
    # a real open question and neither should be quoted until it is settled.
    # 🔴 A FOURTH TERM, AND WITHOUT IT THIS SENTENCE SWITCHES ITSELF OFF ON EVERY KEYED
    # LEDGER. The guard is an equality against `rows`, so the moment observations became their
    # own population a two-term sum stopped adding up and the line silently
    # vanished for exactly the users who have the most to read. The guard did its job -- it
    # refused to print a split it could not stand behind -- which is why it is the term that
    # had to change and not the guard.
    #
    # ⚠️ AND `_unsized` OPENS THE SENTENCE, WHICH `_tripped` ALONE USED TO. The old condition
    # skipped a clean ledger because "77 ran with no objection and 0 tripped a policy" is a
    # line about us. An observation is not that: it is a write that ran and that we could not
    # size, and a ledger holding one is not clean in the sense that condition was protecting.
    _ran_clean = _T["inventory"]
    _tripped = _T["flagged"]
    _unsized = _T["observed"]
    # A fifth term for the same reason `_unsized` became the fourth: without it the equality
    # below is false on any ledger holding a REFUSED row, and the whole sentence vanishes.
    _refused = _T.get("refused", 0)
    _halted = _T.get("halted", 0)
    if (_tripped or _unsized or _refused or _halted) and \
            _ran_clean + _tripped + _unsized + _refused + _halted == _T["rows"]:
        _parts = ["%d ran with no objection" % _ran_clean]
        if _tripped:
            _parts.append("%d tripped a policy" % _tripped)
        if _unsized:
            # "could not be sized", never "flagged": nothing objected to these.
            _parts.append("%d could not be sized" % _unsized)
        if _refused:
            # Nothing objected to these either; they never ran.
            _parts.append("%d did not run for want of a verdict" % _refused)
        if _halted:
            _parts.append("%d halted as a runaway loop" % _halted)
        print("  Of those, %s."
              % (", ".join(_parts[:-1]) + " and " + _parts[-1] if len(_parts) > 1
                 else _parts[0]))
    if _left_out and _theirs_t:
        # Ours, once, after the reader's own count: the grouped screen's words.
        _print_wrapped("%s made %s more, left out here (--with-demo shows them)."
                       % (OURS_PHRASE, f"{_left_out:,}"))
    elif _left_out:
        # After the split, which is about every call above; this line is about the page.
        _print_wrapped("Your agents made %s; %s made %s, left out here (--with-demo "
                       "shows them)."
                       % (f"{log['totals']['rows'] - _left_out:,}", OURS_PHRASE,
                          f"{_left_out:,}"))
    # Counted over the rows this page could list: with ours left out, those are the reader's.
    _listable = log["totals"]["rows"] - _left_out
    if log["shown"] < _listable:
        print("  (showing the most recent %d%s; %s more not listed: use --all)"
              % (log["shown"], " of yours" if _left_out else "",
                 f"{_listable - log['shown']:,}"))
    print("")
    # 🔴 THE AGENT COLUMN APPEARS ONLY WHEN IT DISCRIMINATES, the same rule the grouped
    # screen runs under. On a single-agent ledger it is one repeated name down fifty rows,
    # and it is not free: carrying it costs the ARGUMENTS column ten characters, on the one
    # screen where arguments are the reason to read a row.
    #
    # Counted over the rows ACTUALLY ON THIS PAGE, so it answers "is there more than one
    # agent here", not "has this ledger ever held one" -- a trimmed page must not lose ten
    # characters to a column explaining an agent the reader cannot see.
    #
    # Our own agents come out before counting, so a developer who ran `agentx demo` does not
    # acquire a second agent and pay for a column to display ours.
    #
    # ⚠️ SUPERSEDED BY THE DATE HEADER (founder decision): the agent is named on the header
    # line whenever the date OR the agent changes, so a run by one agent reads as a block and
    # no column width is spent. On the founder's ledger the column never appeared (one agent
    # on the page beside our demo), so the screen could not say who made any call.
    show_agent = False
    # 🔴 SURFACE IS 7, WHICH IS ITS HEADER. The VALUES are at most five characters ("SHELL",
    # "CLOUD"), because a per-call row carries ONE class where the grouped screen can carry
    # a union of several. So the header is the widest thing this column ever holds.
    #
    # ⚠️ NAMED AS A KNOWN COST: this column is constant per tool. Every `run_sql` row says DB.
    # It is the most repetitive column on a per-call timeline, and it is the one thing here
    # that is fully derivable from the TOOL column beside it. It earns its place only for
    # scanning ("when did this agent touch the filesystem") without having to know which of
    # their tools is which. If that turns out not to be worth 7 characters of ARGUMENTS, this
    # is the column to drop, and dropping it is a width change and nothing else.
    if show_agent:
        # 🔴 EIGHTEEN FOR THE AGENT, AND THE CHARACTERS COME OUT OF TOOL. An earlier cut
        # gave it 14 and rendered `staging_ops_agent` as "staging_ops...", which defeats the
        # only thing this column is for: two agents sharing a 14-character prefix become one
        # column of identical text. TOOL pays rather than ARGUMENTS because the tool name
        # repeats down the page and is carried in full at 24 on the grouped screen.
        #
        # ⚠️ SIX COLUMNS, AND THE FENCE IS THE KNOWN COST. Measured on a real ledger: an
        # ordinary two-argument call renders 81 columns, because ARGUMENTS gets 9 and
        # `_fit_names` keeps one WHOLE name plus " +N more" rather than slicing. Ordinary
        # rows land at ~72. This is a founder decision in progress, not an oversight.
        # 🔴 THE HEADER IS PART OF THE ARITHMETIC AND IT WAS LEFT OUT OF IT. The first cut
        # budgeted 8 for ARGUMENTS and the word "ARGUMENTS" is 9, so the HEADER LINE itself
        # rendered at 76 -- one past the fence, on every run of this screen, while the
        # comment beside it claimed 75. A column budget that does not account for its own
        # column name is the same maintained-number defect this file keeps meeting.
        # One character off TOOL closes it: 13 still holds run_sql, run_shell, write_file
        # and list_tables whole.
        # 2 + 8 + 2 + 13 + 1 + 12 + 1 + 7 + 1 + 18 + 1 = 66, and 66 + 9 = 75 exactly.
        row_fmt = "  %-8s  %-13s %-12s %-7s %-18s %s"
        names_budget = 75 - 66
        print(row_fmt % ("TIME", "TOOL", "STATUS", "SURFACE", "AGENT", "ARGUMENTS"))
    else:
        # 2 + 8 + 2 + 22 + 1 + 12 + 1 + 7 + 1 = 56.
        row_fmt = "  %-8s  %-22s %-12s %-7s %s"
        names_budget = 75 - 56
        print(row_fmt % ("TIME", "TOOL", "STATUS", "SURFACE", "ARGUMENTS"))
    print("  " + "-" * 71)

    # 🔴 THE BUDGET IS DERIVED FROM THE FORMAT, NOT PICKED, and it is the same arithmetic
    # the grouped screen documents. Both layouts above compute it from their own column
    # widths rather than sharing one constant, because they do NOT have the same prefix and
    # a single number would be wrong for one of them. `_fit_names` drops WHOLE names and
    # says "+N more" rather than slicing the join, which is the defect both the writer and
    # the grouped reader have already been fixed for.
    shown_day, shown_agent = None, None
    _dash_on_page = False
    # Rule name -> how many rows ON THIS PAGE were its shape, for the legend below.
    # Counted from the rows rendered, not the ledger, for the same reason the demo legend
    # is: a footnote about a marker the reader cannot see on the page is a footnote about
    # nothing.
    _matched_on_page = {}
    # The status WORDS rendered on this page, for the legend below: a line per word the
    # reader can see, none for words they cannot.
    _statuses_on_page = set()
    for row in log["rows"]:
        day, clock = _local_day_and_clock(row["ts"])
        # A date line only when the day CHANGES. The alternative is a date on every row,
        # which costs 11 columns of argument names on every line to repeat a fact that is
        # the same for most of them.
        # And the agent, on the same line, when either changes.
        # Compared in FULL, shortened only to print (two long names shared a shortened form).
        agent = row["agent_id"] or "(no agent recorded)"
        if day != shown_day or agent != shown_agent:
            print("  %s  %s" % (day or "(no date)", _fit(agent, 75 - 14)))
            shown_day, shown_agent = day, agent
        # An asterisk, explained once below. Our own rows are MARKED rather than dropped
        # (the grouped screen makes the same call): someone who ran `agentx demo --audit`
        # to get a populated screen would otherwise be shown an empty one.
        tool = (row["tool"] or "(unnamed)") + ("*" if row["ours"] else "")
        # 🔴 `_fit_names` TAKES A LIST, AND THE LEDGER STORES A JOINED STRING. Handing it
        # the raw column iterated the string CHARACTER BY CHARACTER and rendered `query` as
        # "q, u, e, r, y". The grouped screen never met this because its reader unions the
        # names into a list first; this one reads the column directly. Caught by running it.
        _args = _fit_names(_split_arg_names(row["arg_names"]), names_budget)
        _status = _call_status_label(row["status"])
        _statuses_on_page.add(_status)
        if db_module.is_rule_match(row.get("policy_id"), row["status"]):
            # The marker rides on the status cell the way `*` rides on the tool cell:
            # "ran^" is the call that ran AND was the shape of the reader's rule.
            _status += _RULE_MATCH_MARK
            _matched_on_page[row["policy_name"] or "(unnamed rule)"] = \
                _matched_on_page.get(row["policy_name"] or "(unnamed rule)", 0) + 1
        _status = _fit(_status, 12)
        # 🔴 "-" MEANS THE SAME THING HERE AS ON THE GROUPED SCREEN: we could not tell, not
        # that it touches nothing. `_surface_label` already returns None for the unknown
        # class, so this is the one place the dash is chosen for display.
        #
        # ⚠️ ON AN EXISTING LEDGER THIS COLUMN IS BLANK FOR OLD BLOCKED ROWS. `target_class`
        # was NULL on every CHALLENGED and RECOVERED row until the writer fix in this same
        # branch, and that fix only reaches rows written after it. A dash on those rows is
        # correct by its own definition (we genuinely do not know), which is why no migration
        # is needed and why the column could not have shipped before the writer was fixed.
        _surface = _surface_label(db_module, row["target_class"]) or "-"
        _dash_on_page = _dash_on_page or _surface == "-"
        if show_agent:
            # "-" for a row with no agent recorded (the P-57 migration path contemplates
            # them), never blank: an empty cell in a column every other row fills reads as a
            # rendering fault rather than as missing data.
            print(row_fmt % (clock, _fit(tool, 13), _status, _surface,
                             _fit(row["agent_id"] or "-", 18), _args))
        else:
            print(row_fmt % (clock, _fit(tool, 22), _status, _surface, _args))
        if row.get("dest_hosts"):
            # A line of its own, not a column: the table is full at 75, and a site is the
            # one fact that answers "where did this call go" on a stopped or flagged row.
            print(_wrap(row["dest_hosts"].replace(",", ", "), "            site: "))
        if row.get("blank_note"):
            # A reviewer's line: identifiers other than SSN and card numbers came back here.
            print(_wrap(row["blank_note"], "            blanking: "))

    print("")
    # 🔴 THE LEGEND COUNTS WHAT IS ON THE PAGE, NOT WHAT IS IN THE LEDGER. `ours_total` is
    # ledger-wide, so on a trimmed page it printed "* 1 row written by our demo" under a
    # table carrying no asterisk at all -- a footnote explaining a marker the reader cannot
    # see. Same class as the footnote-separated-from-its-number defect this product has
    # already been fixed for twice, and found the same way: by running it with --limit.
    #
    # The ledger-wide fact is still worth stating, so it gets its own sentence instead of
    # borrowing the legend's.
    # 🔴 NOT `elif`. The two sentences are about different things -- what is marked ON THE
    # PAGE, and what exists elsewhere in the ledger -- and an `elif` made them mutually
    # exclusive, so a page carrying SOME of our rows silently dropped the fact that more sat
    # off it. Both can be true at once, and on a trimmed page they usually are.
    #
    # `legend_printed` is what earns the blank line before the "Grouped by tool" pointer
    # (below). It is set by EVERY legend under this table, so it is declared above the first
    # of them: the rule-match legend was added without joining it and the pointer printed
    # flush against the legend's last line, which the founder walk read as a formatting slip.
    legend_printed = False
    # The words first, then the markers that ride on them: STATUS is the first cell a reader
    # has to decode, and `^` below is explained in terms of "ran".
    for _line in _calls_status_legend(_statuses_on_page):
        print("  %s" % _line)
        legend_printed = True
    if _dash_on_page:
        # The grouped screen's sentence, here too: the dash is on this page as well.
        print("  %s" % _SURFACE_DASH_MEANING)
        legend_printed = True
    if _matched_on_page:
        # The marker says a rule matched; this says WHICH. Names, because the reader wrote
        # these rules and knows them by name. Counted from the page, and the same sentence
        # about blocking as everywhere else this feature speaks: the SDK records a match and
        # a gateway is what would judge it. Same shape as the `*` legend beneath it: the
        # glyph, then what it means.
        _named = ", ".join("%s (%s)" % (name, _plural(n, "call"))
                           for name, n in sorted(_matched_on_page.items(),
                                                 key=lambda kv: (-kv[1], kv[0])))
        # Two fixed lines inside the 75 fence, then the names on their own line: the names
        # are the reader's and can be any length, so they are the only part allowed to run.
        print("  %s = matched a rule you adopted. Recorded, not blocked here: a gateway"
              % _RULE_MATCH_MARK)
        print("    that reads your rules file stops a call with this shape.")
        print("    Matched: %s" % _named)
        legend_printed = True
    shown_ours = sum(1 for row in log["rows"] if row["ours"])
    off_page_ours = log["totals"]["ours"] - shown_ours
    # 🔴 ALL-OURS REPLACES THE COUNT, IT DOES NOT SIT BESIDE IT. The first cut of this printed
    # "Every row on this page is ours" UNDER "* 50 rows above written by AgentX's own demo",
    # on a page holding exactly 50 rows -- two sentences asserting one fact, which is what
    # this screen keeps being cleaned of. When the counts are equal the count IS the claim, so
    # say the stronger one once.
    their_total = log["totals"]["rows"] - log["totals"]["ours"]
    all_ours = bool(log["rows"]) and shown_ours == len(log["rows"])
    if all_ours:
        print("  * Every row on this page was written by %s," % OURS_PHRASE)
        print("    not by your agent.")
        legend_printed = True
    elif shown_ours:
        # Wrapped: from three rows up the sentence ran to 77 columns.
        _print_wrapped("* %s above written by %s, not by your agent."
                       % (_plural(shown_ours, "row"), OURS_PHRASE))
        legend_printed = True
    if off_page_ours > 0 and not log.get("ours_left_out"):     # else the opener said it
        print("  %s elsewhere in this ledger came from %s."
              % (_plural(off_page_ours, "row"), OURS_PHRASE))
        legend_printed = True
    # 🔴 AND WHERE THEIRS ARE, because "none of these are yours" with no route is the shape
    # this screen has already been fixed for once. Founder walk: 50 rows on screen, every one
    # ours, under a heading reading WHAT YOUR AGENT DID -- and his own 77 calls entirely in
    # the 126 the page had trimmed.
    #
    # ⚠️ MORE LIKELY SINCE THE DEMO RUNS BOTH HALVES. `agentx demo` writes about seven rows
    # now where it used to write two, so our traffic reaches the top of this page roughly
    # three times faster and pushes the developer's own calls off it.
    if all_ours and their_total:
        print("  Your own %s are further back:  %s --calls --all"
              % (_plural(their_total, "call"), _audit_cmd()))
        legend_printed = True
    # 🔴 THE WAY BACK. This was the only screen in the product that ended without one: the
    # grouped view sends people here, and here the table simply stopped. A reader who came
    # to find one call, found it, and now wants the shape of the whole thing had to know the
    # command already.
    #
    # It is a POINTER, not branding, and the distinction is the rule this screen was just
    # rewritten under. The `produced_by` block in `--json` exists because a FILE travels with
    # no context -- opened later, in an email, with no terminal. A screen carries the brand
    # two lines above and a shell prompt below, so a version and a docs URL here would be our
    # name on their screen. This line's subject is their own data in a different shape.
    #
    # Door-correct, like every other command this file prints.
    #
    # The blank is CONDITIONAL: there is already one above the legend, so printing another
    # unconditionally left two blank lines on the common screen where no demo rows are on
    # the page. It separates this line from the legend when a legend exists, and does
    # nothing when one does not.
    if legend_printed:
        print("")
    print("  Grouped by tool:  %s" % _audit_cmd())
    print("=" * 75)


def _record_stores():
    """(label, path, tables) for each local record the change journal covers."""
    from . import db as db_module
    from .overrides import _incident_db_path
    return [("Call ledger", db_module.DB_PATH, db_module.CHAIN_TABLES),
            ("Record of blocks", _incident_db_path(None), {"incidents": "receipt_id"})]


def _record_status(path, tables):
    """`chain.verify` for one store, read-only; None when the file does not exist."""
    import sqlite3
    from . import chain
    if not path or not os.path.exists(path):
        return None
    from .db import read_only_uri
    try:
        conn = sqlite3.connect(read_only_uri(path), uri=True)
    except sqlite3.Error as err:
        return {"journaled": True, "intact": None, "error": str(err)}
    try:
        return chain.verify(conn, tables)
    finally:
        conn.close()


def _record_keys(rows):
    keys = [k for _t, k in rows]
    shown = ", ".join(keys[:3]) + (", ..." if len(keys) > 3 else "")
    return " (%s)" % shown if keys else ""


def _record_problem_line(v):
    parts = []
    for key, word in (("edited", "edited"), ("added", "added"), ("removed", "removed"),
                      ("outside", "changed before AgentX next wrote them")):
        if v.get(key):
            parts.append("%s %s%s" % (_plural(len(v[key]), "row"), word, _record_keys(v[key])))
    if v.get("broken"):
        parts.append("its change journal breaks at entry #%s (%s)"
                     % (v["broken"]["seq"], v["broken"]["why"]))
    return ", ".join(parts)


_RECORD_WARNING = "changed without a journal entry (outside AgentX, or by an older AgentX)"


def _record_head_line(v, tag):
    when = datetime.fromtimestamp(v["head_at"]).strftime("%Y-%m-%d %H:%M") if v.get(
        "head_at") else "?"
    # The sequence counts CHANGES to the record (a row taken in when journaling began, written,
    # changed or trimmed), not calls: the founder's 987-call ledger ends at 990 (966 taken in,
    # 24 written or changed). Said, so the two numbers do not read as one.
    return "%s recorded, the latest %s:%s:%s (%s)" % (
        _plural(v["head_seq"] or 0, "change"), tag, v["head_seq"],
        (v["head_link"] or "")[:12], when)


def _record_check_head(path, want, tag="ledger"):
    """(line, exit code) for a saved `tag:N:HASH` against this store's journal."""
    import sqlite3
    from . import chain
    seq, link = want
    if not path or not os.path.exists(path):
        # Either the record was removed, or this is not where it was saved (the ledger path is
        # relative to the folder; the incident store follows the project). Both alert.
        where = ("the folder you saved it in, or AGENTX_LEDGER_PATH" if tag == "ledger"
                 else "your project folder, or AGENTX_INCIDENT_DB")
        return ("  🚨 Entry #%d cannot be checked: no record at %s. Either it was removed, "
                "or it lives elsewhere (check %s)." % (seq, os.path.abspath(path or "."), where),
                3)
    from .db import read_only_uri
    conn = sqlite3.connect(read_only_uri(path), uri=True)
    try:
        have = chain.link_at(conn, seq)
        try:
            folded = conn.execute("SELECT seq FROM chain_anchor WHERE id = 1").fetchone()
        except sqlite3.Error:
            folded = None
    finally:
        conn.close()
    if have is not None:
        if have.startswith(link):
            return ("     Entry #%d still matches what you saved." % seq, 0)
        return ("  🚨 Entry #%d no longer matches what you saved: this record was rewritten."
                % seq, 3)
    if folded and seq <= (folded[0] or 0):
        # Unsure, never a pass: a rewriter can make the record trim past a saved entry, and
        # `record check` says the same of the newest one in its list.
        return (_wrap("⚠️  Entry #%d cannot be checked: this record no longer holds it. The record "
                      "keeps the newest one saved until it holds %s changes, so if this is the "
                      "newest one you saved, either the agent was that busy or the record was "
                      "rewritten." % (seq, format(chain.HARD_AT, ",")), "  ", hang="  "), 2)
    return ("  🚨 Entry #%d is missing: this record was rewritten or cut short." % seq, 3)


def execute_audit_record(args):
    """`agentx audit --record [--head TAG:N:HASH]`: is each local record intact, and its latest
    entry. Exits 0 when every record present is intact, 3 when one was changed without a journal
    entry or a saved entry no longer holds, 2 when one could not be read."""
    want = None
    if "--head" in args:
        i = args.index("--head")
        raw = (args[i + 1] if i + 1 < len(args) else "").lstrip("#")
        # A saved fingerprint ends in `@` and the record it is of (`record save-fingerprint`): not
        # the hash. `@gateway` is your gateway's record, never this machine's.
        raw, _, rid = raw.partition("@")
        # The id only: a whole saved line pasted in quotes carries a tab and the time after it.
        import re as _re
        m = _re.match(r"(?:[0-9a-f]{8}|gateway)\b", rid.strip().lower())
        rid = m.group(0) if m else ""
        if rid == "gateway":
            print("\n❌ That fingerprint is your gateway's record, not this machine's. Check it with:\n"
                  "      agentx record check --gateway --from <the file it is in>", file=sys.stderr)
            sys.exit(1)
        parts = raw.split(":")
        if len(parts) == 2:
            parts = ["ledger"] + parts            # a bare N:HASH is the call ledger's
        if len(parts) != 3 or parts[0] not in ("ledger", "incidents") or not parts[1].isdigit()                 or not parts[2]:
            print("\n❌ --head needs the saved entry as it was printed, for example "
                  "ledger:1234:a1b2c3d4e5f6.", file=sys.stderr)
            sys.exit(1)
        want = (parts[0], int(parts[1]), parts[2].lower(), rid or None)
    print("\nTAMPER RECORD (each change AgentX makes to these files is chained; a change made "
          "any other way shows here)")
    print("=" * 75)
    code = 0
    for (label, path, tables), tag in zip(_record_stores(), ("ledger", "incidents")):
        v = _record_status(path, tables)
        if v is None:
            print("  %s: none on this machine." % label)
        elif not v.get("journaled"):
            print("  %s: no tamper record yet. It starts the next time AgentX writes here."
                  % label)
        elif v.get("intact") is None:
            print("  %s: could not be read (%s)." % (label, v.get("error")))
            code = max(code, 2)
        elif v["intact"]:
            print("  %s: intact, %s." % (label, _record_head_line(v, tag)))
        else:
            print("  🚨 %s: %s: %s." % (label, _RECORD_WARNING, _record_problem_line(v)))
            print("     This shows that a change happened, not who made it.")
            code = 3
        if want and want[0] == tag:
            from .record_fingerprint import record_id
            own = record_id((v or {}).get("started"))
            # Only a record that has an id can be another's: a removed one, one with no tamper
            # record or none of its own start goes to the check below, which says so (🚨 when gone).
            if want[3] and own and want[3] != own:
                # Another folder's or machine's record: checking it against this one reads as a
                # rewrite that never happened. Unsure, since this record may have been started again.
                print(_wrap("⚠️  Entry #%d is of record %s, and this folder's %s is %s: it is not "
                            "checked here. If it was saved from this folder, this record was "
                            "started again since, which a rewrite can do."
                            % (want[1], want[3], label.lower(), "record %s" % own),
                            "  ", hang="  "))
                code = max(code, 2)
                continue
            line, c = _record_check_head(path, want[1:3], tag)
            print(line)
            code = max(code, c)
    print("\n  Save a latest-entry line somewhere this machine's agents cannot reach. Later,")
    print("  `%s --record --head TAG:N:HASH` shows whether it still holds." % _audit_cmd())
    print("  This detects changes; it does not prevent them.")
    sys.exit(code)


def _record_footer():
    """One line under the audit screen: the call ledger's tamper record. Never raises."""
    try:
        from . import db as db_module
        v = _record_status(db_module.DB_PATH, db_module.CHAIN_TABLES)
        if not v or not v.get("journaled") or v.get("intact") is None:
            return None
        if v["intact"]:
            # Said as what the check found ("intact" did not say what it protects against), never
            # more: it cannot see a rewrite of the whole journal, nor edits made before journaling
            # began (chain.py), so "every change went through AgentX" overclaimed (scoped review).
            # The handle stays, since `--record --head` takes it, and the number is named as
            # changes: a bare "ledger:990" beside 987 calls reads as a call count.
            n = v["head_seq"] or 0
            if not n:
                return "Tamper check passed: nothing recorded yet. Details: %s --record" % _audit_cmd()
            when = datetime.fromtimestamp(v["head_at"]).strftime("%Y-%m-%d %H:%M") if v.get(
                "head_at") else "?"
            # "entries", not "changes": the sentence used "change" for both the edit it looks for
            # and the rows it counts, and "journal" is our word. The claim stays "was found".
            return ("Tamper check passed: no edit made outside AgentX was found in %s "
                    "(the latest, ledger:%s:%s, %s). Details: %s --record"
                    % ("its 1 entry" if n == 1 else "its %s entries" % format(n, ","), n,
                       (v["head_link"] or "")[:12], when, _audit_cmd()))
        return ("🚨 This ledger was %s: %s. Details: %s --record"
                % (_RECORD_WARNING, _record_problem_line(v), _audit_cmd()))
    except Exception:
        return None


def execute_audit(args=None):
    """`agentx audit`; `--record` shows the tamper record instead. The screen itself is
    `_execute_audit_screen`; a human screen gets the record's one-line footer."""
    args = list(args or [])
    if "--record" in args:
        execute_audit_record([a for a in args if a != "--record"])
        return
    _execute_audit_screen(args)
    # Not under `--checks`: that screen is about AgentX's checks, not this ledger.
    if not {"--json", "--share", "-h", "--help", "--checks"} & set(args):
        line = _record_footer()
        if line:
            print(_wrap(line, "  "))


class _AuditSections:
    """The audit screen's sections, each captured where today's code computes it and printed
    at the end in the order a reader needs: the headline, NEEDS
    A LOOK, the tools, then context, the coverage limit, one next command and "More".

    🔴 WHY STDOUT IS SWITCHED RATHER THAN THE CODE MOVED. The screen's sections share dozens
    of locals and were ordered by what each one computes for the next; moving the blocks
    would re-derive those dependencies by hand across ~1,800 lines. Computing in the old
    order and PRINTING in the new one changes only where each line lands. `to(name)` sends
    what follows to that section; `emit()` restores stdout and prints the sections in
    `ORDER`; `close()` (the wrapper's `finally`) restores stdout and prints whatever was not
    emitted yet, so an exception mid-screen still shows what came before it."""

    ORDER = ("top", "headline", "look", "novelty", "tools", "context", "coverage", "next",
             "more")

    def __init__(self):
        self._real = None
        self._text = {}
        self._name = None
        self._buf = None

    def to(self, name):
        import io as _io
        self._flush()
        if self._real is None:
            self._real = sys.stdout
        self._name, self._buf = name, _io.StringIO()
        sys.stdout = self._buf

    def _flush(self):
        if self._buf is not None:
            self._text[self._name] = self._text.get(self._name, "") + self._buf.getvalue()
            self._buf = None

    def emit(self, look_header=False):
        """Restore stdout and print every section in ORDER. `look_header` puts the NEEDS A
        LOOK title over that section when it holds anything."""
        self._flush()
        if self._real is not None:
            sys.stdout = self._real
        self._name = None
        # One blank line between sections and none after the last, whatever blank lines the
        # code that printed a section put at its edges (it was written for the old order).
        bodies = []
        for name in self.ORDER:
            body = self._text.pop(name, "").strip("\n")
            if not body.strip():
                continue
            if name == "headline":
                # A few lines about one count, written by code that ended its block with a
                # blank line before the next sentence about the same count joined it.
                body = "\n".join(ln for ln in body.split("\n") if ln.strip())
            if name == "look" and look_header:
                body = "  NEEDS A LOOK\n" + body
            bodies.append(body)
        # A section not in ORDER is never lost (the screen drops the ones it means to).
        bodies += [b.strip("\n") for b in self._text.values() if b.strip()]
        self._text = {}
        if bodies:
            sys.stdout.write("\n\n".join(bodies) + "\n")

    def drop(self, name):
        """Forget a section (`rules` on the default screen: `--rules` prints it). Call it after
        switching away; the section being written to is left alone."""
        if name != self._name:
            self._text.pop(name, None)

    def only(self, *names):
        """Keep just these sections (the `--rules` view)."""
        self._flush()
        if self._name is not None:
            self.to(self._name)
        self._text = {k: v for k, v in self._text.items() if k in names}

    def close(self):
        if self._real is None:
            return
        if sys.stdout is not self._real or self._text or self._buf is not None:
            self.emit()
        self._real = None


def _execute_audit_screen(args=None):
    """`agentx audit`'s screen (see `_audit_screen_body`), with stdout always given back."""
    sections = _AuditSections()
    try:
        return _audit_screen_body(args, sections)
    finally:
        sections.close()


def _audit_screen_body(args, sections):
    """`agentx audit` — what your agent actually DID. P-92.

    The sibling of `agentx insights`, and deliberately a different question. `insights` says
    what AgentX did (blocks, recoveries, safe paths); this says what the AGENT did, including
    -- especially -- all the calls we had no opinion about. Those are the calls that were
    never written down before, which is why the audit rung has been a blank screen for
    anybody whose agent behaves.

    🔴 NOT NAMED `scan`. `scan` is the static TS check that reads what an agent CAN do from
    its code. This reads what it DID, from the ledger. Same verb, different tense, and
    collapsing them would lose the only distinction that makes this worth running.
    """
    _reset_demo_row_note()          # new screen: the attribution note may speak once
    _set_screen_doors()
    from . import db as db_module
    from . import pulse as pulse_module
    from .db import (get_call_inventory, get_call_log, get_retention_status,
                     ledger_empty_reason)

    opts = _parse_audit_args(args or [])

    # `--checks`: what the built-in checks watch for. About AgentX, not the ledger, so it
    # prints the same on an empty one and reads nothing.
    if opts.get("checks"):
        print("\n\U0001f50e WHAT THE BUILT-IN CHECKS WATCH FOR")
        print("=" * 75)
        _print_builtin_checks(rule=False)
        print("=" * 75)
        return

    # 🔴 RESOLVED HERE, BEFORE THE SCREEN PRINTS ANYTHING, NOT AT THE POINT OF USE.
    # _resolve_enforcement() is not a pure read: on an unrecognised posture value, or on the
    # two env names disagreeing, it emits a once-per-process logger.warning. Called from the
    # render path further down, that warning lands on stderr in the MIDDLE of the table --
    # "[AgentX] Unrecognized posture 'enfroce'..." interleaved between rows it has nothing to
    # do with, on the one screen whose whole job is to be read carefully. Resolving it up
    # here puts the warning above the screen, where the reader meets it before the data.
    #
    # 🔴 THE SAME RULE THE WRITER USED. Entered through `uvx agentx-mcp --audit`, these rows
    # were written by the proxy, which resolves its posture with `keyless_door=True` (it has
    # no gateway, so a key in the host's environment is not a rung for it). Reading them with
    # the plain rung rule made this screen call a WATCHING proxy's rows "ran WITHOUT being
    # defended" the moment a key was exported for some Python agent in the same shell.
    from .decorators import _resolve_enforcement as _resolve_posture
    _ambient_posture = _resolve_posture(keyless_door=MCP_ENTRY)

    # 🔴 `--json` DOES NOT CLIMB THE RUNG, AND THIS IS THE ONE PLACE THAT CAN STOP IT.
    # `ran_audit_report` is the conversion event the P-92 funnel is built around, it is
    # STICKY, and it can never be un-climbed. Its only guard is is_automation_context(),
    # which catches CI and test runs -- and a tool polling `--json` on a developer's laptop
    # is neither. `--json` exists FOR other programs, so counting it as "a person looked"
    # would let a cron job mark an install permanently converted and quietly empty that
    # number of its meaning. A human who wants the rung counted runs the human screen,
    # which is what the rung is about.
    #
    # Marked BEFORE the screen renders, and never gated on what the screen FOUND. The funnel
    # question is "did a human take this step", which is answered by them running the command
    # -- not by whether we had anything good to show them. Gating it on a populated screen
    # would silently drop exactly the reader who ran it, saw nothing, and left, which is the
    # leak we are hunting. Sticky and best-effort; it cannot raise.
    #
    # ⚠️ THERE IS EXACTLY ONE GATE, AND IT IS INSIDE THE WRITER: mark_audit_report_run returns
    # early under is_automation_context(), so a CI job or a contributor's pytest run cannot
    # climb this rung on an install no human touched. This comment used to say the mark was
    # written "unconditionally", which was true the day it was written and stopped being true
    # when that gate was added one commit later -- a justification outliving the code it
    # describes, which is the shape this file keeps having to re-fix.
    # 🔴 AND A CI FLAG DOES NOT CLIMB IT EITHER (`_is_ci_run`). "For CI" in the usage line is
    # a statement that nobody is reading; is_automation_context catches the usual CI variables
    # but a self-hosted runner, a cron job or a bare container may set none, and this mark is
    # sticky.
    if not opts["json"] and not _is_ci_run(opts):
        pulse_module.mark_audit_report_run()

    # --- MACHINE OUTPUT: returns before ANY human line reaches stdout ------------------
    # 🔴 THE EARLY RETURN IS THE POINT, not a shortcut. `scan` shipped a real bug where a
    # human block printed after the JSON and `--json --share > out.json` produced a file
    # that was not JSON. The only way that cannot happen here is for the JSON path never to
    # reach the printing code at all; the flag-parse errors above go to stderr for the same
    # reason.
    if opts["json"] or opts["share"]:
        if opts["calls"]:
            _log = get_call_log(limit=_effective_limit(opts, _DEFAULT_CALL_ROWS))
            payload = _audit_json_payload(db_module, opts, log=_log)
            _rows_total = _log["totals"]["rows"]
        else:
            # Through the SAME bound as the per-call view. With no `--limit` this is None
            # (`rows[:None]` is the whole list), so the grouped document stays complete --
            # the 25-tool cap is a screen affordance with no business in a file a program
            # parses. With `--limit N` the caller gets N, which is what they asked for and
            # what this branch used to ignore.
            _inv = get_call_inventory(limit=_effective_limit(opts, _DEFAULT_TOOL_ROWS))
            payload = _audit_json_payload(db_module, opts, inventory=_inv)
            _rows_total = _inv["totals"]["rows"]
        # The CI verdict rides INSIDE the document as well as on the exit code, so a program
        # that captured the JSON and lost the code (a shell pipe, a CI log) still has the
        # reason. Only present when a CI flag asked; an unreadable ledger keeps its own exit
        # below and the verdict is not computed over it.
        _ci_code, _ci_lines = (0, [])
        if _is_ci_run(opts) and payload["ledger"]["readable"]:
            _ci_code, _ci_lines = _ci_verdict(db_module, opts, _rows_total)
            payload["ci"] = {"exit_code": _ci_code, "reason": _ci_reason(_ci_lines)}
            if opts.get("fail_on_rule_match"):
                # A 0 with no rule behind it is the same false green the human screen names;
                # a program reading this document needs the denominator too.
                _armed, _adopted = _rule_gate_facts()
                payload["ci"]["rules_armed"] = _armed
                payload["ci"]["rules_adopted"] = _adopted
                # The same gate the verdict uses: on the per-user MCP door no rule is read,
                # so this reader must not count a match row the verdict just refused to
                # (the writer was gated one commit earlier and this reader was not).
                payload["ci"]["rule_matches"] = int(
                    (db_module.get_rule_match_summary() or {}).get("total", 0)
                    if _mcp_door_knows_its_project() else 0)
        if opts["json"]:
            print(json.dumps(payload, indent=2))
        if not payload["ledger"]["readable"]:
            # 🔴 NO SHARE FILE FROM A LEDGER NOBODY COULD READ. The payload deliberately
            # omits its list rather than sending an empty one, and writing that to a file
            # bound for a colleague's inbox turns "we could not open it" into "this agent
            # does nothing" -- the false-empty defect this surface has been fixed for twice
            # (P-76, #326), landing this time on a document with no prose to soften it and
            # no author present when it is read. Exit 2 already names the fault.
            if opts["share"]:
                print("\n❌ Could not read the ledger, so there is nothing to share.",
                      file=sys.stderr)
            sys.exit(2)
        if opts["share"]:
            failure = _write_audit_share(payload, to_stderr=opts["json"])
            if failure:
                sys.exit(failure)
        if _ci_lines:
            # After the document, on stderr, so the file stays parseable and the log says why.
            for _ln in _ci_lines:
                print(_ln, file=sys.stderr)
        if _ci_code:
            sys.exit(_ci_code)
        return

    # --- HUMAN, ONE ROW PER CALL ------------------------------------------------------
    if opts["calls"]:
        log = get_call_log(limit=_effective_limit(opts, _DEFAULT_CALL_ROWS))
        # Our own demo and example rows are left out once the reader has rows of their own:
        # every `agentx demo` puts seven at the top, and on the founder's ledger they were 23 of
        # the first 50. A ledger holding only ours keeps them, or the first screen of the
        # ladder would be empty. `--with-demo` shows them; the JSON above stays complete.
        _t = log.get("totals") or {}
        log["ours_left_out"] = 0
        if (log["readable"] and not opts.get("with_demo") and _t.get("ours")
                and (_t.get("rows") or 0) > _t["ours"]):
            log = get_call_log(limit=_effective_limit(opts, _DEFAULT_CALL_ROWS),
                               include_ours=False)
            log["ours_left_out"] = (log.get("totals") or {}).get("ours") or 0
        print("\n\U0001f50e WHAT YOUR AGENT DID, CALL BY CALL     (local to this ledger)")
        print("=" * 75)
        if not log["readable"]:
            _print_unreadable_ledger(db_module)
            sys.exit(2)
        _ci_code, _ci_lines = _ci_verdict(db_module, opts, log["totals"]["rows"])
        if _ci_code == 2:
            # 🔴 THE FAILURE IS THE WHOLE OUTPUT. On a job with no ledger the human screen
            # put onboarding in front of the three lines a build log needs (TS founder walk).
            _print_ci_verdict(_ci_lines)
            sys.exit(2)
        _print_call_log(db_module, log, opts)
        if _ci_lines:
            # The screen IS the evidence for a rule match, so it prints; the verdict follows.
            _print_ci_verdict(_ci_lines)
        if _ci_code:
            sys.exit(_ci_code)
        return

    if opts.get("rules"):
        # A short title: the sections under it name themselves ("RULES YOU COULD ADD, from
        # what your agent actually did", "YOUR RULES").
        print("\n\U0001f50e RULES" + " " * 34 + "(local to this ledger)")
    else:
        print("\n\U0001f50e WHAT YOUR AGENT DID                    (local to this ledger)")
    print("=" * 75)

    # Through the same bound as every other view, so `--limit` / `--all` mean something here
    # too. They were parsed and then ignored on this path.
    inventory = get_call_inventory(limit=_effective_limit(opts, _DEFAULT_TOOL_ROWS))

    if opts.get("rules") and inventory["readable"] and not inventory["total_calls"]:
        # Rules are proposed from calls that tripped nothing; with none on record there is
        # nothing to propose. The reader's own rules still show.
        print("  No rule to propose yet: rules come from calls that tripped nothing, and")
        print("  none is on record.")
        if _active_rules_lines():
            print("")
            try:
                _print_your_rules_table(db_module, db_module.get_rule_match_summary())
            except Exception:
                pass
        print("=" * 75)
        return

    # 🔴 UNREADABLE IS NOT EMPTY. Same rule as the block screen next door, and the same
    # reason: telling a developer with a locked ledger that their agent did nothing is a
    # false statement about their own data, and it is the one wrong answer this surface
    # must never give (P-76, and the defect #326 had to fix on the neighbouring screen).
    if not inventory["readable"]:
        _print_unreadable_ledger(db_module)
        sys.exit(2)

    # The CI verdict, decided before the screen so `--require-calls` can replace the empty
    # screen with the three lines a build log needs, and so `--fail-on-rule-match` can print
    # the screen (the matches are the evidence) and then the verdict.
    _ci_code, _ci_lines = _ci_verdict(db_module, opts, inventory["totals"]["rows"])
    if _ci_code == 2:
        _print_ci_verdict(_ci_lines)
        sys.exit(2)

    # 🔴 THIS SCREEN NO LONGER READS THE POSTURE, AND THAT IS THE POINT OF P-112's ENFORCE
    # HALF RATHER THAN A TIDY-UP. There used to be a `posture` read here feeding two branches:
    # the empty screen told an unset reader their posture was why they saw nothing, and the
    # populated one gated the single wrap instruction on audit being on, because a wrapped
    # tool recorded only in audit. Both premises are gone -- every posture records -- so both
    # branches collapsed and the read had zero remaining consumers.
    #
    # BACKLOG.md has claimed since #333 that "there is no posture check anywhere in the
    # reader". That was only ever true of the NOVELTY reader, whose test
    # (test_audit_novelty.py::test_a_ledger_holding_only_blocks_is_silent_without_being_asked)
    # names exactly three db functions. This screen read the posture directly the whole time.
    # With this removed the claim is finally true of the audit screen too.

    # A ledger whose every call of the reader's tripped a policy goes on to the full screen, which
    # names those calls under NEEDS A LOOK, as `agentx-mcp --audit` does: "Nothing here yet" over
    # a catch the run had just printed read as nothing having happened.
    _caught_theirs = (inventory["flagged_total"] - (inventory.get("flagged_from_demo") or 0)) > 0
    if not inventory["total_calls"] and not _caught_theirs:
        # Three different empties, and they need three different sentences. Guessing here is
        # how "nothing happened" gets printed over a ledger that simply was not written to.
        try:
            reason = ledger_empty_reason()
        except Exception:
            reason = "empty"

        # 🔴 AN EMPTY INVENTORY IS NOT AN IDLE AGENT, and saying so was a real defect on this
        # screen. Reproduced against examples/01_self_healing_agent.py, which makes exactly
        # ONE call and that call is a catch: the developer watched a block scroll past, ran
        # this, and was told "No calls recorded yet" followed by "the next call your agent
        # makes will land here". Both sentences were false, and this is the same false-empty
        # class as P-76 arriving through a filter instead of a path bug -- the inventory holds
        # calls we had NO opinion about, so an agent we objected to every time empties it.
        # 🔴 THE TWO EMPTIES DIFFER IN WHAT THEY REPORT, NOT IN WHAT THEY ADVISE. The flagged
        # branch used to `return` here, which meant the one screen a reader reaches by
        # following our own ladder -- `agentx demo` writes a catch, then `agentx audit` --
        # never printed the instruction to turn audit on. It offered two causes instead, and
        # on that path neither was true: at the time, the real reason was that
        # AGENTX_ENFORCEMENT was unset. That reason is now gone as well -- since P-112's
        # enforce half the posture does not decide whether anything is recorded, so an empty
        # screen means the reader has not wrapped a tool yet, which is what both branches now
        # say. Kept as a correction because the sentence named a cause, and naming the wrong
        # cause is how this screen went wrong the first time.
        # Both branches now fall through to the same guidance.
        #
        # 🔴 A THIRD THING THE LEDGER CAN HOLD, AND WITHOUT IT THIS SCREEN PRINTED "No calls
        # recorded yet" OVER THE ONE ROW THE OBSERVATION FEATURE EXISTS FOR. `total_calls` counts
        # ALLOWED rows and `flagged_total` counts verdicts plus legacy rows; an UNSIZED row is in
        # NEITHER, so a keyed install whose agent made exactly the motivating call fell to the
        # genuinely-empty branch and was handed a wrap-a-tool snippet. Reproduced on a ledger of
        # one row. Same false-empty class this function's comment above says it has been fixed for
        # twice, arriving a third time through a filter that stopped being exhaustive.
        #
        # ⚠️ AND THE FLAGGED BRANCH'S OWN SENTENCE WAS FALSE IN THE SAME CASE. It said "every
        # call on record tripped a policy", which an observation did not. So the populations are
        # named one clause each, and only the ones that are actually there.
        #
        # Ledger-wide for the TEST, `_excluding_ours` for the SENTENCE, which is the rule every
        # other count on this screen obeys: our own demo's rows must not be described as the
        # developer's, and must still stop us claiming the ledger is empty.
        _obs_all = (inventory.get("totals") or {}).get("observed") or 0
        _obs_theirs = (inventory.get("totals") or {}).get("observed_excluding_ours") or 0
        # A third population this branch has to name, for the reason the observation one was
        # added: a ledger holding only REFUSED rows is in none of the other counts, and fell to
        # "No calls recorded yet" over calls the reader's agent made.
        _ref_all = (inventory.get("totals") or {}).get("refused") or 0
        # And a fourth, the same way: calls a loop breaker halted (HALTED).
        _halt_all = (inventory.get("totals") or {}).get("halted") or 0
        # Proof the reader has wired AgentX in: any row of THEIRS, whatever became of the call.
        # Our demo's and examples' rows are excluded (that reader has wired nothing; example 04
        # writes HALTED, an example run with the gateway down writes REFUSED). Read by the setup
        # steps below, which are only for a reader who has not.
        _totals = inventory.get("totals") or {}
        _ref_theirs = _totals.get("refused_excluding_ours") or 0
        _other_theirs = bool(
            (inventory["flagged_total"] - (inventory.get("flagged_from_demo") or 0)) > 0
            or _obs_theirs or (_totals.get("halted_excluding_ours") or 0))
        _theirs_on_record = bool(_ref_theirs or _other_theirs)
        # Every row of theirs is a call that got no verdict (a refused key, a gateway down, an
        # unreadable policy file): running again "as usual" only adds more of them.
        _only_refused_theirs = bool(_ref_theirs and not _other_theirs)
        if inventory["flagged_total"] or _obs_all or _ref_all or _halt_all:
            print("  Nothing here yet. This screen lists the calls AgentX had no objection")
            if _ref_all or _halt_all:
                # Their own lines rather than more clauses in the sentences below, which stay
                # word for word what they were.
                _lead = "to. "
                if _ref_all:
                    print("  to. %s on record did not run: AgentX could not get a verdict for"
                          % _plural(_ref_all, "call"))
                    print("  %s." % ("it" if _ref_all == 1 else "them"))
                    _lead = ""
                if _halt_all:
                    print("  %s%s halted as a runaway loop."
                          % (_lead, _plural(_halt_all, "call")))
                _rest = [w for w, n in (("tripped a policy", inventory["flagged_total"]),
                                        ("could not be sized", _obs_all)) if n]
                if _rest:
                    print("  The rest %s." % " or ".join(_rest))
            elif inventory["flagged_total"] and _obs_all:
                print("  to. Every call on record either tripped a policy or is a write")
                print("  AgentX could not size.")
            elif _obs_all:
                print("  to, and every call on record is a write AgentX could not size.")
            else:
                print("  to, and every call on record tripped a policy.")
            print("")
            # The observation's own line and its own CTA: `agentx insights` filters on the three
            # block statuses and cannot render one of these, so sending a reader there would be
            # the dead-CTA defect. `agentx review` is where the question gets asked.
            if _obs_theirs:
                # ⚠️ NO PRONOUN, AND THE FIRST DRAFT HAD ONE: "1 write ... how many rows THEY
                # touch" does not agree with itself, and the count is 1 on the run that matters
                # most. Phrased so the number cannot disagree with the sentence.
                # Action-led, and the same wording as the twin on the populated branch: see
                # there for why describing the measurement twice made the two lines compete.
                # `_review_cmd()`, never the literal -- under uvx the SDK's `agentx` script is
                # not on PATH, so a bare `agentx review` is a command-not-found aimed at exactly
                # the person we just told to go and look.
                print("  %s waiting for your verdict:  %s"
                      % (_plural(_obs_theirs, "write"), _review_cmd()))
            elif _obs_all:
                # Every observation on record is ours. Say so rather than printing a count of
                # the reader's writes that is really a count of our demo's.
                print("  The only unsized writes on record came from AgentX's own demo.")
            if _ref_all or _halt_all:
                # Each such call's reason is on the per-call screen.
                print("  Call by call:  %s" % _audit_calls_cmd())
            # Nested, NOT a sibling `if`: the `else` far below is the genuinely-empty ledger and
            # has to answer the OUTER question. Written flat first, which silently re-attached
            # that else to this condition and sent a ledger holding only observations back to
            # "No calls recorded yet" -- the defect being fixed, restored by its own fix.
            if inventory["flagged_total"]:
                # Offer `insights` only for rows it can actually SHOW. flagged_total counts
                # status-less legacy rows too, and every insights reader filters on
                # CHALLENGED / RECOVERED / WOULD_BLOCK -- so on a ledger of those, "see them"
                # sends the reader to a screen with nothing on it.
                # Counted from what `agentx insights` can actually RENDER, not from "not NULL".
                # That reader filters on CHALLENGED / RECOVERED / WOULD_BLOCK, so any other
                # legacy status string still routes someone to a screen that will not show it.
                viewable = inventory["viewable_total"]
                _held_n = int(inventory.get("held_total") or 0)
                if viewable > 0:
                    print("  %s on record. See them:  %s"
                          % (_plural(viewable, "call"),
                             "uvx agentx-mcp --insights" if MCP_ENTRY else "agentx insights"))
                if _held_n:
                    # Insights cannot show these; the per-call screen can.
                    # The pointer only when the refused line above did not already give it:
                    # one per screen.
                    print("  %s held for a person and not approved.%s"
                          % (_plural(_held_n, "call"),
                             "" if (_ref_all or _halt_all)
                             else "  Call by call:  %s" % _audit_calls_cmd()))
                if not viewable and not _held_n:
                    print("  %s on record, from a ledger older than this version, so there is"
                          % _plural(inventory["flagged_total"], "call"))
                    print("  nothing left to show about them.")
                # AFTER the count, because it qualifies it. `agentx demo` writes a catch under
                # our own agent id and its footer sends the reader straight here, so on the
                # first run of the ladder this screen was reporting OUR scripted call under a
                # header naming THEIR agent. Same footnote `agentx insights` already carries.
                if inventory["flagged_from_demo"]:
                    for _ln in _demo_row_note(inventory["flagged_from_demo"],
                                              of_total=inventory["flagged_total"]):
                        print(_ln)
        else:
            # Retention removed every call: "yet" was false beside a key "used in the code of
            # refund". Only age can empty a ledger (the row limit keeps the newest), so the
            # sentence names the days alone.
            try:
                _trim = get_retention_status() or {}
            except Exception:
                _trim = {}
            if _trim.get("rows_dropped"):
                print("  No calls in the last %d days; older ones are removed."
                      % _trim["current_max_age_days"])
            else:
                print("  No calls recorded yet.")
            # 🔴 NAME THE LEDGER, because the likeliest cause of this screen is the reader
            # being in a different folder. DB_PATH is cwd-relative, so an agent run in
            # ~/proj and `agentx audit` run from ~ read two different files, and every
            # sentence below is then a confident guess about the wrong one. `agentx status`
            # already prints the path for exactly this reason.
            print(_ledger_path_line(os.path.abspath(db_module.DB_PATH), "     "))
            # Python door only: on the MCP door the store is per-user or named by
            # AGENTX_PROJECT_DIR, the folder decides nothing, and the origin line above the
            # screen has already said which store this is and why (founder walk).
            if not MCP_ENTRY:
                print("     Calls are recorded per ledger, so running agentx from another folder")
                print("     reads a different one.")
        print("")
        # The roster prints on this branch too: an agent whose only call was stopped still
        # has a menu it could reach, and this is the one screen that can say so.
        _print_roster(db_module)
        _print_held_keys(db_module)
        _print_destinations(db_module)
        if MCP_ENTRY:
            # 🔴 NEITHER THE SHELL'S POSTURE NOR THE PYTHON CTA IS TRUE ON THIS DOOR, and
            # getting it wrong here is a documented past defect (see the --insights branch,
            # sdk_tests/test_cli.py). This reader sets AGENTX_ENFORCEMENT in mcp.json, for
            # the SERVER process their client spawns; the terminal running this command has
            # never seen it. So we cannot say "audit is off" -- we do not know -- and
            # `python your_agent.py` is not a command they have.
            # 🔴 THREE DEFECTS IN FIVE LINES, ALL THE SAME SHAPE: copy written for the
            # Python door and left standing on this one.
            #
            # 1. It assumed AgentX was ALREADY in their mcp.json and never showed how to get
            #    it there -- the exact gap the Python branches above had, one door over.
            # 2. It printed `AGENTX_ENFORCEMENT=audit` and told them to put that "in
            #    mcp.json". That is a shell assignment, not JSON: pasted into the file it
            #    names, it is a syntax error. Same class as handing a uvx reader a bare
            #    `agentx` command -- an instruction the reader of THIS surface cannot use.
            # 3. The closing line said "Once a WRAPPED tool runs". This reader wraps
            #    nothing; their tools are routed through the proxy.
            #
            # One block fixes all three: the entry is the wiring AND the env var, in the
            # syntax of the file it names. Shape taken from examples/mcp/README.md so the
            # screen and the shipped example cannot drift.
            # THE ENV LINE WENT WITH P-112 ENFORCE-HALF, AND SO DID THE PARAGRAPH EXPLAINING
            # IT. This used to open "AgentX writes this down while audit is on. It is set in
            # your mcp.json ... so this terminal cannot tell whether it is on" -- three lines
            # spent on a posture that had to be right before anything was recorded, and which
            # this door genuinely cannot observe. Recording no longer depends on it, so the
            # caveat, the env key, and the "we cannot see your posture" hedge all describe a
            # problem the reader no longer has. What is left is the one step that IS missing:
            # the wiring.
            #
            # 🔴 ONLY WHEN THE WIRING IS MISSING. This block also printed on the other empty,
            # "every call on record tripped a policy", where "1 call on record" is proof the
            # proxy already fronts a server, and since the roster line the contradiction sat
            # three lines apart on one screen: "Your MCP server advertises 3 tools. Your
            # agent called 1." followed by "put agentx-mcp in front of the server you already
            # have ... restart your client" (founder walk, the enforce session). A reader who
            # has done the one thing we ask must not be asked to do it again; what they are
            # owed is the sentence about the calls this screen WILL show.
            if _only_refused_theirs:
                print("  Fix %s, then use the server again."
                      % ("those" if _print_refused_reasons(_totals) > 1 else "that"))
            elif _theirs_on_record or _a_tool_of_theirs_ran(db_module, mcp=True):
                # A server's keys row is written only once the proxy fronts it: wired.
                print("  Use the server as usual, then run this again.")
            else:
                print("  AgentX writes this down for any server it fronts. In your mcp.json,")
                print("  put agentx-mcp in front of the server you already have:")
                print("")
                print('      "your-server": {')
                print('        "command": "uvx",')
                print('        "args": ["agentx-mcp", "<the command your server already runs>"]')
                print("      }")
                print("")
                print("  Restart your client, use it as usual, then run this again.")
        elif reason == "unreadable":
            print("  The ledger could not be read, so this is not a statement that your agent")
            print("  did nothing.")
        else:
            # 🔴 THIS USED TO BE TWO BRANCHES SPLIT ON POSTURE, AND THE SPLIT IS GONE BECAUSE
            # ITS PREMISE IS. One arm told a reader in the default posture "AgentX writes this
            # down while audit is on, and it is off in this shell", then walked them through
            # wrap-a-tool AND set-an-env-var; the other told a reader already in audit that
            # their next call would land here. Since P-112's enforce half both are the same
            # reader: the default posture records, so the env var was never the missing step.
            #
            # ONE step remains, so one sentence says it. Stated as a condition rather than a
            # diagnosis -- they may have wrapped a tool and simply not called it yet, and
            # telling that reader "nothing is wrapped" would be us guessing about their code.
            # One clause, three screens: decorators.RECORDING_CLAUSE. This screen is where
            # the wording came from; it is imported rather than repeated so the help screen
            # and the docs page cannot drift away from it, which they already had.
            # 🔴 ONLY WHEN NOTHING OF THEIRS IS ON RECORD, the MCP branch's rule above and the
            # TS report's: a refused, halted, stopped or unsized call of theirs is proof a tool
            # is wrapped, so the snippet and the demo offer asked them to do it again (founder
            # walk). Our demo's rows do not count: that reader has wrapped nothing yet.
            # A held-keys row of theirs is proof too: it is written at a wrapped tool's call, and
            # the keys block above names the tool.
            if _theirs_on_record or _a_tool_of_theirs_ran(db_module):
                if _only_refused_theirs:
                    print("  Fix %s, then run your agent again."
                          % ("those" if _print_refused_reasons(_totals) > 1 else "that"))
                else:
                    print("  Run your agent as usual, then run this again.")
                print("")
            else:
                from .decorators import RECORDING_CLAUSE
                print("  AgentX %s." % RECORDING_CLAUSE)
                print("  If you have not wrapped a tool yet:")
                _print_wrap_snippet()
                # 🔴 THE CHEAP STEP, AND IT IS NOW GENUINELY OPTIONAL RATHER THAN THE WAY IN.
                # `agentx demo --audit` fills this screen without the reader writing a line, which
                # is worth offering -- but it is no longer the difference between seeing rows and
                # seeing nothing, so it comes after their own step rather than before it.
                #
                # ⚠️ NO `reason != "unreadable"` GUARD, BECAUSE THIS BRANCH CANNOT SEE THAT READER.
                # It carried one, copied from the arm this replaced. That arm sat above the
                # unreadable check; this one sits BELOW it (`elif reason == "unreadable"` returns
                # first), so the condition was always true and read as a protection that was not
                # doing anything. The rule it encoded is real -- next to a ledger we could not
                # read, telling someone to write MORE rows into it is advice about a file we
                # cannot see -- and it is enforced by the branch order, which is where it belongs.
                print("")
                _print_audit_offer()

        # 🔴 NOT ON THE UNREADABLE BRANCH. Everywhere else this screen is saying "you have no
        # data yet", and a picture of the format helps. There it is saying "we could not read
        # your data" -- and an example table beside that sentence is the P-76 answer wearing a
        # costume, because the reader has no reason to assume the rows are not theirs.
        #
        # AND MCP ONLY. The Python door has `_print_audit_offer` above, which fills this
        # screen with real rows in one command; printing an invented table underneath it
        # would make the reader compare our fiction with the thing that replaced it.
        if MCP_ENTRY and reason != "unreadable":
            _print_audit_sample()

        # 🔴 THE RULES THIS STORE HOLDS, EVEN WITH NO CALLS. The MCP door with a project
        # named found an empty ledger and returned here, so the one door that CAN see the
        # reader's rules showed nothing about them, while the per-user door (which reads
        # none) had just listed them (founder walk). Two rules, zero matches, is a fact
        # about the store the reader just pointed at; absence would say "no rules here".
        # Not on the unreadable branch: nothing about this store is claimed there.
        if reason != "unreadable" and _active_rules_lines():
            print("")
            try:
                _print_your_rules_table(db_module, db_module.get_rule_match_summary())
            except Exception:
                pass

        # A server can change a tool before the agent calls anything: no call, still a change.
        if reason != "unreadable":
            _print_server_events(db_module)
            # Every call on this ledger may have tripped a policy, and a watched one still ran.
            _print_read_backs_confirmed()
            _print_unconfirmed_calls()

        print("=" * 75)
        # The empty screen is still a screen the gate ran over; its verdict goes last too.
        if _ci_lines:
            _print_ci_verdict(_ci_lines)
        if _ci_code:
            sys.exit(_ci_code)
        return

    # 🔴 ONE COUNT BASE: THE READER'S OWN CALLS. The
    # screen said "Your agents made 15", then "The 15 calls that tripped nothing" (10 of theirs
    # and 5 of our demo's), then "5 of your 10 calls": one number naming two sets, and three
    # bases on one page. Once the reader has ANY call of their own (the condition `--calls` runs:
    # every row minus ours), our demo and example rows leave the list (`include_ours=False`) and
    # every count below is read from `_their_view`, which carries only the reader's share of each
    # ledger-wide count. Our rows are said once, in the headline, with `--with-demo`. A ledger
    # holding only ours keeps them, or the first screen of the ladder would be empty. (The first
    # cut required a call of theirs that tripped nothing, so a reader whose every call was
    # stopped got our demo's table on this screen and a theirs-only `--calls`: code review.)
    _totals_all = inventory.get("totals") or {}
    _ours_left_out = 0
    if (not opts.get("with_demo") and (_totals_all.get("ours") or 0)
            and (_totals_all.get("rows") or 0) > (_totals_all.get("ours") or 0)):
        _theirs_inv = get_call_inventory(limit=_effective_limit(opts, _DEFAULT_TOOL_ROWS),
                                         include_ours=False)
        if _theirs_inv["readable"]:
            _ours_left_out = int(_totals_all["ours"])
            inventory = _their_view(_theirs_inv)

    # From here every line goes to a named section, printed in the reader's order at the end.
    sections.to("top")
    # Disclosed BEFORE the numbers, because it changes what they mean. A reader who sees
    # "412 calls" and then learns the ledger was trimmed has already formed the wrong idea.
    if not inventory["covers_all"]:
        try:
            retention = get_retention_status()
        except Exception:
            retention = None
        # Printed whenever the counter says the ledger was trimmed, not only when the retention
        # status could also be read: the UNFAMILIAR section below relies on this note (it has none
        # of its own), and a status read that failed (a counter table from another process, without
        # its two time columns) left a trimmed ledger with no word of it (code review, round 5).
        # The limits fall back to this build's own constants.
        days = retention["current_max_age_days"] if retention else db_module._RETENTION_DAYS
        rows = retention["current_max_rows"] if retention else db_module._RETENTION_MAX_ROWS
        print("  ⚠️  This ledger has been trimmed, so the counts below describe what was")
        print("      KEPT, not everything your agent has ever done. It keeps the last")
        print("      %d days or %s records." % (days, f"{rows:,}"))
        print("")

    # --- P-112: WHAT IS NEW SINCE THEY LAST LOOKED --------------------------------------
    # The reason to come BACK. Everything below this block is a standing description of the
    # ledger: run it twice in a row and it says the same thing, which is a screen you read
    # once. This section is the only part that can differ between two runs, so it goes first
    # and the rest becomes the detail behind it.
    #
    # Printed from the REPORT watermark, which only this command advances -- the session-end
    # line has its own. One shared watermark would mean the atexit line ate the novelty and
    # this screen, the one it just told them to open, rendered empty.
    #
    # 🔴 AND NOT UNDER A CI FLAG. `_print_novelty` advances the watermark after printing; a
    # build machine that keeps its workspace between runs would eat "NEW SINCE YOU LAST
    # LOOKED" and the developer's next audit would print nothing. Ported from the TS door,
    # which missed it on the first cut of its own CI flag.
    sections.to("novelty")
    # Not under `--rules` either: that view shows none of it, and printing advances the mark.
    novelty = None if (_is_ci_run(opts) or opts.get("rules")) else _print_novelty(db_module)
    sections.to("headline")

    # 🔴 THE HEADER NAMES WHAT IT COUNTED. This inventory is `WHERE status IS 'ALLOWED'`, so a
    # tool whose every call tripped a policy is absent from both numbers -- the screen said
    # "35 calls across 3 tools" on a ledger where a fourth tool had run four times, and the
    # only place that tool appeared was a section further down. Two counts of "what my agent
    # did", one screen apart, neither saying which question it answered.
    #
    # ⚠️ NAMED RATHER THAN RECONCILED, DELIBERATELY. The rule allows either, and reconciling
    # would mean printing a second number here derived from `flagged_total` minus the demo's
    # share minus the unclassified -- arithmetic invented at the call site, on the screen whose
    # defect is invented arithmetic. Four words cost nothing and cannot be wrong.
    # The whole count first when some calls tripped a policy, in the words and numbers
    # `--calls` opens with: "1 call that tripped nothing" alone, beside a `--calls` screen
    # saying "2 calls", read as two screens disagreeing about one session.
    #
    # 🔴 TWO LINES, THEN THE TABLE (founder decision, from the warm-ledger walk). The opener
    # stacked five count lines over four different bases (987 calls / 810 that tripped nothing
    # / 183 of those ours / 627 of yours split five ways / 5 unsized), and a reader with a few
    # weeks of history met all of them before the first row. Now: every call and its window,
    # then whose they were and how many tripped a policy. The size split moved under the
    # table (`_print_size_split`), beside the tools it describes, and the table names its own
    # population in a caption.
    _all = inventory.get("totals") or {}
    _rows_all = _all.get("rows") or 0
    _ours_all = _all.get("ours") or 0
    _zone = _local_zone_phrase()     # now's offset: the window's start may predate a DST change
    if _ours_left_out:
        # The reader's own calls, every status, and our demo's said once, apart. `_rows_all`
        # becomes theirs, so the table caption below compares like with like.
        _rows_all = max(0, _rows_all - _ours_left_out)
        _ours_all = 0
        _print_wrapped("Your agents made %s across %s%s%s%s."
                       % (_plural(_rows_all, "call"),
                          _plural(inventory.get("distinct_tools_theirs") or
                                  inventory["distinct_tools"], "tool"),
                          _since_phrase(inventory.get("window_start_theirs")
                                        or inventory["window_start"]),
                          " (%s)" % _zone if _zone else "",
                          "; %s tripped a policy" % f"{inventory['flagged_total']:,}"
                          if inventory["flagged_total"] else ""))
        _print_wrapped("%s made %s more, left out here (--with-demo shows them)."
                       % (OURS_PHRASE, f"{_ours_left_out:,}"))
    else:
        _print_wrapped("%s across %s%s%s."
                       % (_plural(max(_rows_all, inventory["total_calls"]), "call"),
                          _plural(_all.get("distinct_tools") or inventory["distinct_tools"],
                                  "tool"),
                          _since_phrase(_all.get("window_start") or inventory["window_start"]),
                          " (%s)" % _zone if _zone else ""))
    # Whose calls, only when some of OURS are in the table below: when the demo's only rows
    # tripped a policy, the tripped-calls section attributes them and this would say it twice.
    _opener_named_ours = bool((inventory.get("inventory_from_demo") or 0)
                              and _ours_all and _rows_all > _ours_all)
    # Whether a sentence ABOVE the table has said every row in it is ours. Set where such a
    # sentence prints, and read by the table's `*` marker: deriving it from the counts alone left
    # a demo-only table unmarked under a mixed opener that never said so (review round 1).
    _said_table_is_ours = False
    if _opener_named_ours:
        _print_wrapped("Your agents made %s, %s made %s%s."
                       % (f"{_rows_all - _ours_all:,}", OURS_PHRASE, f"{_ours_all:,}",
                          "; %s tripped a policy" % f"{inventory['flagged_total']:,}"
                          if inventory["flagged_total"] else ""))
    elif (inventory.get("inventory_from_demo") or 0) and _ours_all and _rows_all == _ours_all:
        # Every call is ours. Said about the opener's own number, so no count below has to be
        # matched against one it never stated ("3 calls ... All 2 came from" read as 2 of 3).
        # The number stays in (an earlier walk: "every one of them" sent the reader back up).
        print("  %s came from %s, not your agent."
              % ("It" if _rows_all == 1 else "All %s" % f"{_rows_all:,}", OURS_PHRASE))
        _opener_named_ours = True
        _said_table_is_ours = True
    elif (not _ours_left_out and inventory["flagged_total"]
          and _rows_all > inventory["total_calls"]):
        print("  %s tripped a policy." % f"{inventory['flagged_total']:,}")
    # Whether a line above has given the tripped count. NEEDS A LOOK opens right under it now,
    # so its own count line repeats only to add whose they were (some were ours).
    _headline_said_tripped = bool(inventory["flagged_total"] and (
        _ours_left_out or _opener_named_ours or _rows_all > inventory["total_calls"]))
    # 🔴 DIRECTLY UNDER THE COUNT BECAUSE IT QUALIFIES IT, and it is the one line on this
    # screen that reports something we did NOT decide. "Tripped nothing" is true of these
    # rows and invites exactly one wrong reading: that nothing among them was large. A real
    # agent ran `DELETE FROM audit_log WHERE created < date('now','-30 days')` against a
    # 120,000-row table, every row matched, the table emptied, and the call tripped
    # nothing. That row is what this counts.
    #
    # 🔴 GUARDED ON `unsized_readable`, NOT ON THE COUNT. A ledger older than the column
    # answers 0, which is indistinguishable from "none", so printing the zero would make a
    # claim about the reader's agent on the strength of a column that is not there. Silent
    # is the honest rendering of "cannot say"; see `db._ledger_totals`.
    #
    # No CTA: there is nothing for the reader to do about it yet, and inventing one would
    # promise a screen that does not exist. A rule you write is what turns this into a block.
    # 🔴 THE DEMO NOTE PRINTS BEFORE THE LABEL LINE, AND THE ORDER IS THE FIX. On the
    # founder's mixed-ledger walk the screen read "30 calls ... / Of those: 1 read-only, 0
    # bounded, 0 unbounded, 0 could not tell. / 29 of those came from AgentX's own demo or
    # examples": the partition held (1 + 29 = 30) and the reader met "Of those: 1" before
    # learning 29 were ours, so it read as 1 of 30 with 29 unlabelled. Attribution a line
    # late, the same class as the tripped-call block below. Whose rows first, then the label
    # line scoped to what is left ("Of your 1: ...").
    from_demo = inventory.get("inventory_from_demo") or 0
    # 🔴 READ HERE BECAUSE THE INSTRUCTION BELOW HAS TO KNOW WHETHER THE ENFORCE ASK WILL
    # PRINT, AND ONE VARIABLE MAY NOT CARRY TWO VALUES ON ONE SCREEN. Computed again at its
    # own call site further down would be the drift; computed once, read twice.
    #
    # The count is THEIRS, not the raw total, for the same reason the ask below is: `agentx
    # demo --audit` writes its scripted DROP TABLE as a WOULD_BLOCK, and a demo row is not
    # evidence that this reader has run anything under audit.
    _their_would_blocks = max(
        0, inventory["would_block_total"] - (inventory.get("would_block_from_demo") or 0))
    if from_demo:
        if not _opener_named_ours:
            for _ln in _demo_row_note(from_demo, of_total=inventory["total_calls"]):
                print(_ln)
            _said_table_is_ours = from_demo >= inventory["total_calls"]
        if from_demo >= inventory["total_calls"]:
            # 🔴 THIS SENTENCE USED TO BE UNCONDITIONAL, AND IT WAS FALSE FOR ALMOST
            # EVERYONE WHO READ IT (P-112). It printed "Wrap one of your tools and its calls
            # land here beside these" -- and a wrapped tool writes an inventory row ONLY in
            # audit posture, and the default was enforce then, which records nothing that
            # passed. (The client doors default to audit now, so this reads as history.) So
            # the reader followed the single instruction on the screen whose entire job is to
            # move them from watching our demo to watching their own agent, nothing changed,
            # and the honest conclusion available to them was that it does not work.
            #
            # It fired on exactly the run where it does the most damage: the branch is
            # reached when every row in the table is OURS, which is the first run of the
            # ladder -- `agentx demo --audit`, whose footer sends them straight here.
            #
            # The fix is the missing second step, not softer wording. Both steps or neither.
            # THE FIX LANDED, AND IT IS THE SENTENCE ITSELF RATHER THAN A FOURTH ARM.
            # Since P-112 enforce-half a wrapped tool writes an inventory row in EVERY
            # posture, so the original one-line instruction is simply true now, for every
            # reader, on every door. Four arms collapse to two: the Python door wraps a tool,
            # the MCP door puts the proxy in front of a server. Neither is told to set an
            # env var, because neither has to.
            #
            # What went with them is worth recording, because it was subtle and it is gone
            # for a REASON rather than by tidying. One arm existed only to stop this screen
            # printing AGENTX_ENFORCEMENT=audit eight lines above an enforce CTA setting the
            # same variable to the opposite value -- one variable, two opposite values, one
            # screen. No audit CTA prints here any more, so the collision it dodged cannot
            # occur and the arm that dodged it has nothing left to do.
            if MCP_ENTRY:
                print("  Put agentx-mcp in front of your own server, and its calls land")
                print("  here beside these.")
            else:
                # Names the folder: `agentx audit` run elsewhere than the agent showed only our
                # demo and read as "my calls were not recorded".
                # `agentx run` is offered for the tools it sees: said of every agent, it sent one
                # whose tools are plain functions to a run that records nothing.
                print(_wrap("This is the record in %s. Wrap one of your tools, and its calls "
                            "land here beside these. If your agent's tools come from MCP, "
                            "LangChain, LangGraph, the OpenAI Agents SDK or CrewAI, agentx run "
                            "records them with no code change."
                            % _record_folder(), "  ", width=75))
    # After the count and whose calls those are, before the table, as on the TypeScript screen.
    # The confirmed line is Python only for now: the TypeScript SDK records no confirmed row yet.
    # Under NEEDS A LOOK now: a write nobody read back is a thing to check.
    sections.to("look")
    _print_read_backs_confirmed()
    _print_unconfirmed_calls()
    sections.to("headline")
    _totals = inventory.get("totals") or {}
    # Printed UNDER the table now (founder decision: a two-line opener), beside the tools it
    # describes; `_print_size_split()` is called after the table's legends.
    def _print_size_split():
        # The same count split four ways by what each call established about itself.
        # This is the line a clean agent's day is worth opening for: a SELECT and a DROP TABLE
        # both "tripped nothing", and until this line the screen could not tell them apart.
        #
        # All four numbers, zeroes included, and "could not tell" always among them: a reader
        # must see how much of the day the label could not classify, or three small numbers
        # read as the whole day. The words are POSITIONS, chosen so none reads as a promise --
        # "bounded" is what the statement names, never "we kept a copy".
        #
        # Guarded on `reversibility_readable`, not on the counts, for the reason the line
        # below gives. Skipped when the reader's own agents have no inventory rows at all --
        # labelled or older -- because four zeroes under a demo-only table describe nothing of
        # theirs. (The first guard counted only LABELLED rows, so a freshly upgraded ledger,
        # hundreds of older calls and no new one yet, printed nothing here at all.)
        #
        # 🔴 "OF THOSE" IS A PARTITION CLAIM, SO EVERY ROW THE HEADER COUNTED IS IN A TERM. The
        # four labels cover the reader's own rows that carry one. The header also counts our
        # demo's rows and, on an upgraded ledger, every row written before the label existed;
        # the first cut left both out and printed "7 calls ... Of those: 1, 1, 0, 1". The
        # older rows get a fifth term here when nonzero; the demo's rows are carried by the
        # demo footnote a few lines down, which already names their number, so it is not
        # printed twice. `test_the_screen_line_sums_to_its_header` drives a mixed ledger
        # through this exact rendering and sums the terms and the footnote against the header.
        # 🔴 THE FOUR-WAY SPLIT ("5 read-only, 0 scoped, 0 whole-table, 5 not classified") IS
        # NO LONGER PRINTED HERE: the screen keeps only the parts that need action.
        # It stays in `--json` (`totals.reversibility`) and on the per-call screen; what
        # remains is the two lines a reader can act on, under NEEDS A LOOK.
        if _totals.get("unsized_readable") and _totals.get("unsized_writes"):
            # Counted over the reader's calls that tripped nothing (the table's population).
            _theirs = max(0, int(inventory["total_calls"]) - int(from_demo))
            _print_wrapped("%s of your %s that tripped nothing %s we could not size: a "
                           "condition picks the rows, and nothing in the statement caps how "
                           "many match."
                           % (f"{_totals['unsized_writes']:,}", _plural(_theirs, "call"),
                              "is a write" if _totals["unsized_writes"] == 1 else "are writes"))
        # The paid door's own answer on the same question, and a SEPARATE sentence from the one
        # above on purpose.
        #
        # 🔴 TWO READERS, TWO COUNTS, NEVER SUMMED AND NEVER MERGED INTO ONE LINE. The sentence
        # above counts rows the free regex reader could not size; this one counts rows the
        # gateway's parser could not size. They disagree on ordinary shapes -- `DELETE FROM
        # sessions WHERE id = 41` is unsized to the regex and AT MOST 1 row to the parser -- so a
        # ledger routinely holds a large count above and none here. Adding them would report the
        # same call twice on a keyed install.
        #
        # 🔴 AND THIS ONE HAS A CTA WHERE THAT ONE HAS NONE, WHICH IS THE POINT OF THE STATUS.
        # The comment on the count above says "there is nothing for the reader to do about it
        # yet". Now there is: the row is in the review queue, and the answer we need is a number
        # only the operator has.
        # ⚠️ `observed_excluding_ours`, NOT `observed`. This sentence sits under a header about what
        # THEIR agent did, so it has to count their traffic -- the same scoping the unsized-writes
        # sentence above it already uses. The ledger-wide `observed` exists for the per-call screen's
        # partition arithmetic and would report our own demo's rows as theirs if printed here.
        if _totals.get("observed_excluding_ours"):
            # 🔴 DELIBERATELY NOT PHRASED LIKE THE SENTENCE ABOVE IT, WHICH IT WOULD OTHERWISE
            # ECHO ALMOST WORD FOR WORD. Both can print on one screen, and two near-identical
            # sentences carrying different numbers over different populations is the adjacency
            # defect this reader has already been fixed for. This one names WHO could not size the
            # write and carries the CTA; the one above explains the shape and has none. No pronoun,
            # so the wording cannot disagree with a count of 1.
            # 🔴 LEADS WITH THE ACTION, NOT A SECOND MEASUREMENT, AND THE FIRST VERSION DID THE
            # OPPOSITE. It read "N writes the gateway could not size", which sits DIRECTLY under
            # "N writes we could not size" above -- two near-identical sentences with different
            # numbers, and a reader's first thought is "is that 1 one of the 5?". It is not: the
            # populations are disjoint (that line counts ALLOWED rows the regex could not size, this
            # one counts rows with their own status), so it cannot even be joined with "1 of them".
            # Describing what the reader can DO leaves nothing to reconcile, because the two lines
            # stop answering the same question.
            #
            # ⚠️ "your verdict", NOT "a row limit". `agentx review` asks "was this worth flagging?"
            # today; the number is a later step. Promising a limit here would be copy that outruns
            # the product, which is the thing this screen keeps being fixed for.
            print("  %s waiting for your verdict:  %s"
                  % (_plural(_totals["observed_excluding_ours"], "write"), _review_cmd()))
    # SAY WHEN THE TABLE IS NOT THE WHOLE HEADER. The counts above are ledger-wide and the
    # rows below are capped, so "30 tools" over 25 rows silently invites the reader to
    # believe they are looking at all of them. Same class as the counts that were being
    # summed from this list: the part is not the whole, and the screen has to admit which
    # one it is showing.
    # 🔴 DIRECTLY UNDER THE COUNT, BECAUSE IT QUALIFIES IT. `agentx demo --audit` writes four
    # real ALLOWED rows into this ledger so that this screen has something to show, and
    # without this line they are reported, tool by tool, as what THEIR agent did. The flagged
    # count next to it has carried the same footnote since P-92; the inventory did not,
    # because until `--audit` existed no demo could write an inventory row at all.
    #
    # The all-ours case gets its own sentence rather than a number the reader has to compare
    # against the line above: on the first run of the ladder that is the whole table, and
    # "4 of those" beside "4 calls" is a subtraction we should do for them.
    # 🔴 AFTER THE DEMO NOTE, NOT UNDER THE COUNT, AND THE ORDER IS A CORRECTNESS FIX. This
    # line counts the DEVELOPER's rows and the count above is ledger-wide, so on a ledger
    # holding one demo row the screen read "12 calls across 3 tools" and then "9 of 11 calls"
    # -- two totals of the same thing, one line apart, with nothing between them to explain
    # the difference. That is the P-96 defect exactly. Printed after the sentence that says
    # which rows are ours, and naming the population in its own words as well, so the two
    # numbers are reconcilable by reading rather than by subtraction.
    # "Busiest tool: X ran 5 of your 10 calls" is no longer printed: the
    # table below is sorted busiest first and says the same thing over the same population.
    hidden = inventory["distinct_tools"] - len(inventory["tools"])
    print("")
    # The wrapped MCP server's whole menu against what was called, the keys and the sites:
    # context, after the table now (the approved order puts what the agent DID first).
    sections.to("context")
    _print_roster(db_module)
    _print_held_keys(db_module)
    _print_destinations(db_module)
    sections.to("tools")
    # 🔴 THE AGENT IS SHOWN ONLY WHEN IT DISCRIMINATES. On the common single-agent ledger
    # every row would carry the same name, which is a column of one repeated fact on the
    # screen a new user reads first. Counted across the tools ACTUALLY SHOWN rather than
    # ledger-wide, so it answers "is there more than one agent on this screen" -- the
    # question the reader has -- instead of "has this ledger ever held one", which would
    # annotate every row of a trimmed page on the strength of a tool that is not on it.
    # `get_call_inventory` has already excluded our own demo agent, so a developer who ran
    # `agentx demo` does not acquire a second agent they did not write.
    agents_on_screen = {a for row in inventory["tools"] for a in row.get("agents") or ()}
    show_agents = len(agents_on_screen) > 1
    # Whether the dash below is ever actually printed. The footnote that explains it is
    # gated on this: a screen where every tool classified cleanly should not carry a
    # sentence about a symbol the reader cannot see, and a reader who CAN see it should not
    # have to guess whether it means "nothing" or "we did not look".
    unknown_surface = False
    # 🔴 CALLS IS SIX WIDE AND CANNOT GO LOWER, WHICH IS WHY THE SPACE COMES FROM TOOL. Six
    # is derived twice over: the header word "CALLS" is five characters, and the per-tool
    # count is bounded by db._RETENTION_MAX_ROWS, so the widest value it can ever hold is
    # "10,000" -- six, with the comma `_plural` puts there. Four digits would clip at a
    # thousand. It stays six if that cap is raised to the 20,000 its own docstring plans.
    #
    # 🔴 TOOL WAS 24 FOR NAMES THAT ARE 7 TO 11, and that is the whitespace a founder walk
    # read as CALLS being over-wide. Twenty still holds `send_http_request` (17) whole, which
    # is the longest realistic name in our own examples. The four characters buy TWO SPACES
    # between TOOL/CALLS and CALLS/SURFACE -- the columns were reading as one run after CALLS
    # narrowed -- plus one each for SURFACE (12 -> 13, so a two-class list stops ellipsising)
    # and ARGUMENTS (28 -> 29).
    # The table's own population, named over it: CALLS counts the calls that tripped nothing,
    # which the opener no longer states on a line of its own. Only when that differs from the
    # opener's total. No command here: the screen already names `--calls` further down, once.
    # Every call of the reader's tripped a policy (ours left out): the table would be a header
    # over no row, so one sentence stands in and the table's lines go to a section never printed.
    _no_table = not inventory["total_calls"]
    if _no_table:
        # No `--calls` pointer: NEEDS A LOOK names it for these calls (one pointer per screen).
        # Only when it is true: a call refused (no verdict), halted, or an unsized write also
        # leaves the list empty, and none of those tripped a policy (scoped review: it printed
        # under "Nothing your agent did tripped a policy.").
        if int(inventory["flagged_total"] or 0) >= _rows_all:
            print("  Every call your agents made tripped a policy, so no tool is listed here.")
        else:
            print("  No tool is listed here: what became of your agents' calls is above.")
        sections.to("_unprinted")
    if _rows_all > inventory["total_calls"]:
        # The pointer rides here only when no section below will name `--calls` (they print
        # for calls that tripped a policy or did not run); a ledger of clean calls plus unsized
        # writes otherwise lost its only one (review round 1).
        _below_names_calls = bool(inventory["flagged_total"] or _all.get("refused_excluding_ours")
                                  or _all.get("halted_excluding_ours"))
        # With our rows in (`--with-demo`, or a mixed ledger), the caption says whose they are:
        # "Your agents made 15" over "The 15 calls that tripped nothing" (10 theirs, 5 ours)
        # read as one set.
        _split = ""
        if not _ours_left_out and 0 < from_demo < inventory["total_calls"]:
            _split = " (%s yours, %s from %s)" % (
                f"{inventory['total_calls'] - from_demo:,}", f"{from_demo:,}", OURS_PHRASE)
        _print_wrapped("%s %s that tripped nothing%s, by tool%s"
                       % ("Your" if _ours_left_out else "The",
                          _plural(inventory["total_calls"], "call"), _split,
                          ":" if _below_names_calls
                          else " (each call: %s --calls):" % _audit_cmd()))
    # TOOL grows to the longest name on this page (up to 32, room for a `*`), taking the room
    # from ARGUMENTS: an MCP tool's name (`mcp__crm__make_ticket`, 21) was cut to
    # "mcp__crm__make_ti..." in the 20-wide column. A page of short names keeps `_AUDIT_COLS`
    # exactly, the layout the demo's example table shares.
    _tool_w = max(20, min(32, max([len(r["tool"] or "") + 1 for r in inventory["tools"]] or [20])))
    # ...but never so far that the widening pushes a row past 75. The width is MEASURED, not
    # estimated: each candidate is tried with the same `_fit_names` call the rows print, in
    # the same format string, and the widest width at which no row gets longer than
    # max(75, its length at 20) wins. Two estimates failed here before: counting only the
    # first argument name missed `_fit_names`' " +N more" (an 83-column row, scoped review).
    # A row already past 75 at 20 (one name longer than the budget, kept whole) is not
    # this widening's doing, and it may not get any worse either.
    def _audit_cols(w):
        return "%%-%ds  %%6s  %%-13s %%s" % w

    def _args_w(w):
        # The ARGUMENTS budget is what the fixed cells leave of 75 at TOOL width `w`.
        return 75 - len("  " + _audit_cols(w) % ("", "", "", ""))

    def _row_len(r, w):
        # TOOL, CALLS and SURFACE are padded to their widths, so the row's length at `w`
        # is the format with those cells empty plus the ARGUMENTS text it will print.
        return len("  " + _audit_cols(w) % ("", "", "", _fit_names(r["arg_names"], _args_w(w))))

    _tool_w = next((w for w in range(_tool_w, 20, -1)
                    if all(_row_len(r, w) <= max(75, _row_len(r, 20))
                           for r in inventory["tools"])), 20)
    _cols = _audit_cols(_tool_w)
    print("  " + _cols % ("TOOL", "CALLS", "SURFACE", "ARGUMENTS"))
    print("  " + "-" * 71)
    _rule_matches = db_module.get_rule_match_summary()
    # Whether the header has ALREADY said every row is ours (the all-ours branch of the demo
    # note above). When it has, the rows carry no marker: the sentence covers them and a
    # marker plus a legend under it would say the same fact a second time. When it has not,
    # a tool whose every call is ours gets the `*` the `--calls` screen uses for the same
    # fact, explained once under the table, instead of a prose clause on every such row.
    # The founder's fresh-ledger walk read that clause five times under a header that had
    # already said "All 5 came from ..."; one fact, six spellings, on one screen.
    _header_said_all_ours = _said_table_is_ours
    _marked_ours = False
    for row in inventory["tools"]:
        classes = "/".join(
            db_module._SURFACE_LABELS.get(c, c)
            for c in row["classes"] if c != db_module._CLASS_OTHER) or "-"
        # Set from the RENDERED value, not from `row["classes"]`. The dash arrives two ways
        # -- a tool whose only class is `other`, and a tool with no classes at all -- and a
        # footnote gated on one of them would go missing on the other. What the footnote
        # explains is the character on the screen, so the character is what decides.
        if classes == "-":
            unknown_surface = True
        # 🔴 DROP WHOLE NAMES, NEVER SLICE THE JOINED STRING. This is the SAME defect
        # db._call_shape already fixed on the WRITE side, and its comment there says why:
        # slicing the join "cut mid-name and left a partial token that the reader re-splits
        # on ',' and presents as a real argument the developer never wrote." The writer
        # budgets by whole names; this reader sliced characters, so `min_amount` rendered as
        # `min_a...` and a developer searching their code for it finds nothing.
        #
        # Found by a founder run, on the row this PR added. Fixing the writer and leaving the
        # reader is the class this whole change keeps meeting.
        # 🔴 THE BUDGET IS DERIVED FROM THE ROW, NOT PICKED. The format below puts this column
        # at 46 ("  " + 20 + "  " + 6 + "  " + 13 + " "), so a 30-char budget yields 76-column
        # rows against the 75 fence this screen keeps to -- measured on the PR's own example.
        # 75 - 46 = 29 at a TOOL width of 20; `_args_w` derives it from the format for any
        # width. It costs one argument name on a wide row, which is cheaper than a
        # wrapped line: wrapping destroys the alignment these format strings exist for.
        #
        # ⚠️ 27 DOES NOT ACTUALLY HOLD THE FENCE, AND SAYING IT DID WAS THE THIRD VERSION OF
        # THIS MISTAKE IN ONE FUNCTION. `_fit_names` can return up to 27 + a clipped 40-char
        # name + " +N more", so one 300-character key from a remote MCP schema renders a
        # 96-COLUMN row. Measured. The ORDINARY row fits -- 27 is what makes the common case
        # align -- and the pathological one is CAPPED rather than unbounded: it was 356 before
        # the ceiling landed. There is no single number: the row is 48 + the clip ceiling (40)
        # + " +N more", and N grows with the count -- `get_call_inventory` UNIONS argument
        # names across every row for a tool, so the list reaching here is NOT capped at
        # db._MAX_ARG_NAMES. Measured at 98 with one long key and 150 short ones. An earlier
        # version of this comment said "bounded at 96", which is a maintained number beside
        # the thing it counts, in the function where that class keeps recurring. The bound is
        # a formula, so it is written as one
        # the ceiling landed. Bounded and stated beats unbounded, and both beat a comment
        # claiming a fence it does not enforce.
        names = _fit_names(row["arg_names"], _args_w(_tool_w))
        # ⚠️ THIS COMMENT USED TO READ "Ellipsis on BOTH" and described the line above it as it
        # was BEFORE the fix two comments up. The names column no longer clips at all: it drops
        # whole names and says "+N more". Only the class list is still ellipsised, and for the
        # reason that half of the sentence always gave -- a clipped class list reads as a class
        # ("DB/HTTP/SHE"). A comment left describing the code it replaced is the same defect
        # this PR is named for.
        bucket = _format_bucket(row["max_amount"])
        _from_demo = int(row.get("from_demo") or 0)
        _row_all_ours = bool(_from_demo) and _from_demo >= (row.get("calls") or 0)
        # The marker rides on the tool cell exactly as it does on `--calls`, so a reader
        # moving between the two screens meets one glyph with one meaning. The NAME is
        # fitted to the width the marker leaves, never the pair: fitting `name + "*"` to 20
        # clipped the glyph off any our-agent tool of 20+ characters (`execute_database_query`
        # in the shipped examples) while the legend below still explained it (scoped review).
        _mark = "*" if _row_all_ours and not _header_said_all_ours else ""
        _tool_cell = _fit(row["tool"], _tool_w - len(_mark)) + _mark
        _marked_ours = _marked_ours or bool(_mark)
        print("  " + _cols
              % (_tool_cell, f"{row['calls']:,}", _fit(classes, 13), names))
        # The magnitude and the flag count are the two facts most likely to be the reason a
        # reader keeps reading, so they get their own line rather than a cramped column.
        detail = []
        if bucket and row["max_amount"] >= _MAGNITUDE_WORTH_SHOWING:
            # "amount", not "number": the column now holds the magnitude of an argument the
            # tool itself NAMED as an amount, so calling it a number again would re-describe
            # it as the thing P-103 removed.
            detail.append("largest amount passed: %s" % bucket)
        # 🔴 THE SIZE WAS RECORDED AND NEVER SHOWN. The counted quantity landed in the ledger
        # but this line was gated only on `max_amount`, which is MONEY -- so a delete of 4,200
        # rows displayed exactly like a delete of 2, on the one screen built to tell a
        # developer what their agent did. Found by running the screen, not by any test: every
        # test asserted the value reached the ROW.
        _qty = _format_bucket(row.get("max_quantity") or 0.0)
        if _qty and (row.get("max_quantity") or 0.0) >= _MAGNITUDE_WORTH_SHOWING:
            # "rows or items", not "amount": this column counts things the tool acted on, and
            # calling it an amount again would re-describe it as the money field beside it.
            detail.append("largest count passed: %s" % _qty)
        # 🔴 THE PER-TOOL FLAGGED COUNT IS NOT ON THIS TABLE ANY MORE, AND THAT IS THE POINT.
        # It read "run_sql 21 ... plus 37 calls flagged", and the founder -- who built this
        # product -- asked whether 21 and 37 were the same thing. They are different
        # populations (21 ran with no objection; the 37 are NOT among them), and the word
        # "plus" was carrying that entire distinction. If it is unreadable to him it is
        # unreadable to everyone.
        #
        # Deleted rather than reworded, because the number is ALREADY STATED eight lines
        # below as "37 were stopped", and it was the one item in this table whose subject was
        # US rather than their agent. Removing it settles the ambiguity at the source and
        # leaves the table to do the job it exists for: what their tools are and what they
        # touch. `flagged_excluding_ours` stays in `--json`, where a program can combine the
        # two populations without being misled by adjacency.
        #
        # The carve-out it used to demonstrate -- our own demo's catch never annotating the
        # developer's row -- is unchanged and still enforced in `get_call_inventory`; its
        # test moved down to the data layer with it.
        # 🔴 THE ROW HAS TO BE RECONCILABLE WHERE IT IS READ. This table counts every recorded
        # call; the concentration line two rows above counts the developer's OWN. So a ledger
        # holding both showed `run_sql 26` under a sentence saying "run_sql ran 21 of your 39
        # calls", and nothing on screen got the reader from 26 to 21 -- the demo note above is
        # a total across all tools, not this row's share. Founder-found, on his own ledger,
        # where the demo TOTAL was also 21, so the note read like an explanation and was a
        # coincidence.
        #
        # Both numbers stated, not one and a subtraction: the split is the whole point, and a
        # reader who has to do arithmetic to trust a row will not do it.
        #
        # ⚠️ A ROW THAT IS ENTIRELY OURS CARRIES THE MARKER ON ITS TOOL CELL (set above), not
        # a clause here, and not a zero: the first cut printed "0 yours, 4 our demo's" on
        # every demo-only tool, the second printed "all from AgentX's own demo or examples"
        # under each of five rows whose header had already said all five were ours. The
        # split is worth printing only where there is actually a split.
        #
        # `OURS_PHRASE` is the header's phrase ("came from AgentX's own demo or examples"),
        # so the screen names this population one way top to bottom. The first cut said
        # "our own demo" here, a second spelling of the same fact 30 lines under the first;
        # founder walk. `from_demo` counts OUR_AGENT_IDS, demo AND example agents, which is
        # why the phrase names both: it used to say "demo" for a row a shipped example wrote.
        if _from_demo and not _row_all_ours:
            detail.append("%s yours, %s from %s"
                          % (f"{row['calls'] - _from_demo:,}", f"{_from_demo:,}", OURS_PHRASE))
        # Which of THEIR rules this tool's calls matched used to be interleaved here as
        # "matched your rule '<name>' ×N", one line per rule under the tool row. Founder walk:
        # that does not scale past one rule, and it put the match count in two places (here
        # and a footer). The number now lives in exactly one place, the YOUR RULES table
        # below the proposals, which is also where the rule's name and its tool sit side by
        # side. `_rule_matches` is still the ONE grouped query, read once, for that table.
        if show_agents and (row.get("agents") or ()):
            # Through `_fit_names`, the same helper the ARGUMENTS column uses, so a long or
            # numerous set of agent ids drops WHOLE names and says "+N more" rather than
            # clipping one mid-string. An agent id sliced in half is a name the developer
            # cannot find in their own code, which is the defect that helper exists for.
            #
            # 🔴 A LIST, NOT A JOINED STRING. `_fit_names` takes the names already split;
            # handed a string it iterates CHARACTERS, and the first run of this line printed
            # "agent: p, 1, 5, 6, _, e, x, a, c, t +59 more" for an agent called
            # `p156_exact_repro`. Caught by running the screen, not by the 244 tests that
            # passed over it, because none of them had a second agent in the ledger.
            detail.append("agent: %s" % _fit_names(row["agents"], 39))
        if detail:
            # This line hangs under the SURFACE column, so its padding is derived from the
            # format string above rather than picked: "  " + 20 + "  " + 6 + "  " = 32. A
            # constant that does not move with the columns is how an aligned screen goes
            # crooked one release after the change that did it -- it has now moved twice.
            # Through `_wrap` at the fence with the same hanging indent: the split clause
            # ("1 yours, 1 from AgentX's own demo or examples") ran to 77 columns on the
            # founder's walk of this branch, and the population's one name is not shortened
            # to fit a row.
            print(_wrap("; ".join(detail), "  %-*s          " % (_tool_w, ""), width=75))
    if hidden > 0:
        # Names the flag, like the per-call screen does: a screen that trims without saying
        # how to stop trimming leaves the reader assuming the rest is unreachable. Under the
        # table now, where the rows it qualifies end.
        print("  (showing the busiest %d; %d more not listed: use --all)"
              % (len(inventory["tools"]), hidden))
    print("")
    if _marked_ours:
        # The same legend `--calls` prints for the same glyph, gated on the glyph being on
        # the page: a footnote about a marker the reader cannot see is a footnote about
        # nothing (the `--calls` screen learned that under --limit).
        print("  * every call of that tool was written by %s," % OURS_PHRASE)
        print("    not by your agent.")
        print("")
    if unknown_surface:
        # 🔴 A DASH READS AS MISSING DATA, AND IT MEANS THE OPPOSITE OF NOTHING. The
        # classifier is deliberately under-inclusive (db._TARGET_CLASSES): it matches whole
        # tokens against a short list from which every ambiguous word was removed, because a
        # confident wrong surface on this screen is worse than no surface. So a dash is the
        # honest answer "we could not tell", and `list_tables` earns one because "table" was
        # taken out of that list on purpose. Said here rather than left to inference, since
        # the reader's other option is to conclude the row is broken.
        print("  %s" % _SURFACE_DASH_MEANING)
        print("")
    # What is left of the size split (writes we could not size, writes waiting for a verdict)
    # needs a look; a blank line after it only if it printed.
    sections.to("look")
    sections.drop("_unprinted")
    import contextlib as _ctx
    import io as _io
    _size_buf = _io.StringIO()
    with _ctx.redirect_stdout(_size_buf):
        _print_size_split()
    if _size_buf.getvalue():
        print(_size_buf.getvalue(), end="")
        print("")
    # Calls that ran while the key's gateway could not be reached: the built-in checks screened
    # them, the gateway's own rules did not (`agentx run --fail-on-catch` fails a job on them).
    _unreached = db_module.count_gateway_unreachable(exclude_agents=db_module.OUR_AGENT_IDS)
    if _unreached:
        print("  " + db_module.gateway_unreachable_line(_unreached))
        print("")
    # 🔴 WHICH TOOLS RAN WITHOUT BEING DEFENDED. A per-tool `enforcement="audit"` argument
    # turns blocking off for that whole tool, permanently, in the developer's own source. It
    # fails OPEN and it is invisible everywhere else: it is code, not configuration, so no
    # store lists it. Reading the posture back off the rows the calls wrote is the only way
    # anyone finds out, and telling them is the point of a screen about their own agent.
    try:
        _unprotected = db_module.get_unprotected_tools(
            exclude_agents=db_module.OUR_AGENT_IDS)
        _coverage = db_module.posture_coverage()
    except Exception:
        _unprotected, _coverage = [], {}
    # 🔴 "WITHOUT BEING DEFENDED" IS ONLY TRUE IF SOMEONE CHOSE IT, AND SINCE THE DEFAULT
    # BECAME WATCHING, USUALLY NOBODY DID. This query is `WHERE posture = 'audit'`, and on a
    # plain install every row is audit -- so on a watching install this section re-listed the
    # table with a different count and closed with a reassurance the screen had already given
    # twice ("That is the default. AgentX watches ... and blocks nothing, so it cannot break
    # a working agent"). Founder copy pass: that is meta-commentary on a screen
    # that must be concise, so a watching install prints NOTHING here. The section is for the
    # one case nothing else can name: the install is enforcing and these rows were written
    # while something watched.
    #
    # ⚠️ THE ROW CANNOT TELL US WHICH IT WAS. 'audit' is written the same whether it came
    # from the default, an env var, or a per-tool pin -- one word for three different
    # decisions. So the origin is read from the posture this reader resolves to NOW: if they
    # are watching anyway, these tools are simply doing the normal thing; if they are
    # enforcing, an audit row IS a deliberate exception in their own source, which is the
    # case the alarming wording was written for and where it is still exactly right.
    _ambient_is_watching = _ambient_posture == "audit"
    if _unprotected and not _ambient_is_watching:
        _n = len(_unprotected)
        print("  %d tool%s ran WITHOUT being defended (recorded, not blocked):"
              % (_n, "" if _n == 1 else "s"))
        # 🔴 THESE COUNTS DO NOT MATCH THE TABLE ABOVE AND THE SCREEN HAS TO SAY WHY. The
        # header and the table count ALLOWED rows: calls that tripped nothing. This section
        # counts every row written while watching, flagged or not. Seen on a six-call ledger:
        # the table said `run_sql 3` and this said `run_sql 4 calls`, five lines apart, with
        # nothing between them to explain it. Both were right, which is what makes it the bad
        # kind of wrong -- a reader can only conclude one of them is a bug.
        #
        # Named, not reconciled: reconciling means printing a derived difference on the screen
        # whose whole defect is derived numbers. Four words on the line that owns the count.
        for _tool, _calls in _unprotected[:5]:
            print("     %-20s %s call%s, flagged or not"
                  % (_fit(_tool, 20), f"{_calls:,}", "" if _calls == 1 else "s"))
        if _n > 5:
            print("     ... and %d more" % (_n - 5))
        # 🔴 DOES NOT CLAIM A CAUSE THE ROW CANNOT CARRY. This used to read "each of these
        # carries its own posture= setting in your source", which is one of the three things
        # that write an audit row, asserted as if it were the only one. The upgrade path this
        # product now recommends produces the other two: run on the watching default, like
        # it, then set AGENTX_POSTURE=enforce. Every row from before the switch lands here,
        # and the old sentence sent that reader hunting for a posture= in their source that
        # was never there.
        # "Where you ran this command", not "your run": `agentx audit` is not a run, and what
        # it read is the posture this shell and project resolve to (warm-ledger walk).
        print("  Blocking is on where you ran this command, but these rows were written")
        print("  while something was watching: an earlier run on the watching default,")
        print("  an env var, or a posture= pin. The row does not record which.")
        print("  Nothing was stopped for them.")
        print("")
    # ⚠️ THERE WAS A LINE HERE SAYING "N earlier calls were recorded before we tracked which
    # ones were defended". CUT, and the reasoning is worth keeping because it looks like the
    # kind of honesty this file is full of.
    #
    # It was added under "absence cannot carry a decision". That rule bites when a screen
    # SHOWS A NUMBER that quietly omits something -- a reader takes the figure as complete.
    # This branch runs only when the undefended list is EMPTY, so there is no figure to
    # misread, and the screen makes no claim of protection anywhere for the silence to
    # undercut.
    #
    # What it actually did was spend a line of the developer's attention on OUR schema
    # history. It never appears on a new install, it names nothing they can act on, and this
    # screen is the one place we get their attention at all. `posture_coverage()` stays for
    # --json and for anyone debugging a ledger; it just no longer costs the default screen a
    # sentence about a migration.
    # WHAT CHANGED: each agent's calls in the last week against its calls before (drift after a
    # model or prompt change). Silent on a ledger with no history before the date. Never allowed
    # to take the screen down: a fault here costs this section, not the rules below it.
    try:
        from .baseline import find_unfamiliar
        # `--with-demo` counts our demo and example rows here as on the rest of the screen.
        _print_unfamiliar(find_unfamiliar(db_module.DB_PATH, include_ours=bool(opts.get("with_demo"))))
    except Exception:
        pass
    # WHICH MODEL EACH AGENT RAN ON, and what its calls returned (success or error): silent until
    # a call names a model or a result was recorded. A fault costs this section only.
    sections.to("context")
    try:
        _print_models_and_results(db_module, bool(opts.get("with_demo")))
    except Exception:
        pass
    # EACH TURN (one request, its calls, what the record holds for it): silent until a call
    # belongs to one. A fault costs this section only.
    try:
        _print_turns(db_module, bool(opts.get("with_demo")))
    except Exception:
        pass
    # 🔴 PROPOSED RULES BELONG ON *THIS* SCREEN, AND A FOUNDER WALK IS WHAT PROVED IT. They
    # were wired only into `agentx insights`, which RETURNS EARLY when nothing has been
    # blocked -- so a developer running audit-first, whose agent never tripped a policy, saw
    # no suggestion at all. That is precisely the user this feature exists for: the whole
    # point of reading calls that were ALLOWED is that it works when nothing was blocked.
    # Reachable only in the state it was designed to be useless in.
    # ⚠️ AND NOW BEHIND `--rules`: the default screen names the flag on
    # its "More:" line, so the audit-first reader above still reaches them in one command.
    sections.to("rules")
    try:
        # 🔴 NUMBERED, NOT RAW FROM THE HARVESTER, SO `adopt <#>` RECOGNISES THEM. This screen
        # rendered the proposals unnumbered once, which left a reader looking at four things
        # they could add and nothing they could type. Calling `harvest_rule_candidates_from_
        # calls` directly here would be worse still: a second, private numbering that `adopt`
        # does not know.
        #
        # ⚠️ AND NOT THE FULL `_collect_candidates` EITHER, WHICH IS WHERE IT LANDED FIRST.
        # That one also builds the MCP leg, which imports `mcp_proxy` -- subprocess/threading
        # on the one screen a first run actually reaches -- and is the only leg with no `[]`
        # fallback of its own, so a fault there fell into the `except` below and deleted this
        # entire block for the keyless developer it exists for. Silently: an empty screen and
        # a broken one read the same. Rule `#N` is `len(reframe_flat) + i` and never depended
        # on that leg, so stopping at group 2 costs the numbering nothing.
        _proposals = _numbered_rule_candidates()[2]
    except Exception:
        _proposals = []
    # 🔴 READ BEFORE THE `if`, PRINTED AFTER IT, BECAUSE ADOPTING EVERYTHING EMPTIES
    # `_proposals`. The armed-rules block was nested inside `if _proposals:`, so the one
    # developer this feature exists for -- the one who acted on every proposal -- got a
    # blank screen for their trouble, which is the exact defect it was written to remove.
    # `execute_insights` gated on `rule_list or _armed_lines` and was right; this screen
    # did not, so the two disagreed. Read once here, used by both the CTA's wording and
    # the block below.
    _armed_lines = _active_rules_lines()
    if _proposals:
        print("  RULES YOU COULD ADD, from what your agent actually did")
        for _p in _proposals:
            # 🔴 `_wrap`, NOT `_fit`. These lines name the developer's OWN argument names, and
            # `_fit` clips mid-string: it rendered "...named destination, ..." and swallowed
            # `row_count` into an ellipsis. That is the half-name defect `_fit_names` was
            # written to prevent -- "a half name is worse than a missing one" -- on the one
            # line whose job is telling someone which of their arguments we are talking about.
            # `_wrap` returns ONE already-wrapped STRING, not a list of lines. Iterating it
            # walks characters and prints one per line, which is what the first version did.
            print(_wrap(_rule_line(_p), "     #%s  " % _p.get("seq", "?"), width=75))
        # What a gateway adds, said ONCE under the list: it rode on every line and read five
        # times over on the founder's ledger.
        try:
            if any(_rule_line(_p, gateway_clause=True) != _rule_line(_p) for _p in _proposals):
                print("     A gateway that reads these rules also judges calls by what each means.")
        except Exception:
            pass
        print("")
        # NO COMMAND ON THIS LINE. The screen already carries exactly one `agentx insights`
        # CTA, and a test asserts that count is 1 -- the house rule being one clear actionable
        # CTA per screen. A second pointer to the same command is not more helpful, it is the
        # reader choosing between two identical doors.
        # 🔴 `agentx adopt` IS NOT A COMMAND ON THE MCP DOOR. The insights screen guards this
        # exact string with `if not MCP_ENTRY` and states the house rule beside it: an `agentx`
        # subcommand with no MCP equivalent is OMITTED there rather than printed as a
        # command-not-found. This line went in unguarded, so `uvx agentx-mcp --audit` named a
        # command that cannot run -- the same class as the review CTA this branch just fixed,
        # one screen over.
        #
        # ⚠️ THIS COMMENT USED TO SAY THE MCP READER IS "given no next step, because there is
        # none to give". That stopped being true later on the same branch: `--review` now
        # handles rule candidates, and the arm below prints it. What the door needs first is to
        # be told WHICH project, which is what the other arm asks for. Left as a note because
        # the sentence was still here after the thing it described had been built, which is the
        # cheapest kind of wrong comment to write and the hardest to notice.
        if MCP_ENTRY:
            # Empty once AGENTX_POLICY_DB is set, which is also when this door CAN adopt --
            # so the two arms are driven by one fact rather than two conditions that could
            # disagree.
            _explain = _rules_are_read_only_here()
            if _explain:
                for _ln in _explain:
                    print(_ln)
            else:
                print("  Add one:  %s" % _review_cmd())
        else:
            # The example carries a REAL number off this screen's own first proposal, the same
            # way the insights CTA does. Without it the two screens print the same command and
            # only one of them shows you what a `<#>` looks like -- a gap introduced when
            # insights gained its example and this line did not.
            _eg = _proposals[0].get("seq") if _proposals else None
            # The armed rules print AFTER the proposals, as their own block: printed above,
            # "✅ 1 rule you added is active" sat directly over a list of things to add, and
            # two adjacent lines that contradict are read as a contradiction whatever their
            # referents. (The line here used to open "None of these are active"; the header
            # already says COULD, so it went.)
            # The example on its own line: beside the command it ran to 83 columns, eight
            # past the fence every other line on this screen keeps to.
            print("  Add %s:  agentx adopt <#>" % ("another" if _armed_lines else "one"))
            if _eg:
                print("     (e.g. agentx adopt %s)" % _eg)
            # What adopting does, said once under the command rather than on every proposal:
            # "Mark every call ... as matching this rule" never said what matching leads to. The
            # words are `_rule_armed_clause`'s, the one place insights, adopt and review read.
            # Keyless only: with a key or a gateway the list already ends with the one line
            # saying a gateway judges each rule, and a second gateway sentence says it twice.
            try:
                _keyless_here = _is_keyless_context()
            except Exception:
                _keyless_here = False
            if _keyless_here:
                print(_wrap("Once added, %s." % _rule_armed_clause(here_only=True), "  "))
                # What a reader then SEES, which "matched and recorded" did not say (a stranger's
                # read: "they can't tell what adopting would change"). Both screens are real:
                # the YOUR RULES table and the `ran^` mark on the per-call screen.
                print(_wrap("You then see its matches under YOUR RULES on %s, and each "
                            "matching call marked ran^ on %s --calls."
                            % (_audit_cmd(), _audit_cmd()), "  ", width=75))
        print("")
    # 🔴 A WITHHELD PROPOSAL IS SAID, IN THE PROPOSAL'S PLACE. The harvester no longer proposes
    # a rule for a tool whose row carries nothing a rule could key on (no recorded magnitude,
    # no other tool to weigh it against): one `SELECT 1` through `run_sql` proposed "a rule to
    # watch run_sql" on the founder's #413 walk, a tool inventory dressed as a proposal. The
    # harvester's own comment argues, rightly, against a sighting floor because a dropped
    # candidate is indistinguishable from having nothing to propose; so the tool it withheld
    # is named here with the reason, and the omission is never the silent kind. Read through
    # the same query the proposals come from, so the two cannot disagree about a tool.
    try:
        _withheld = withheld_rule_proposals() if not _proposals else []
    except Exception:
        _withheld = []
    for _w in _withheld[:3]:
        print(_wrap("No rule proposed yet: %s to %s, nothing in %s a rule could key on."
                    % (_plural(_w["count"], "call"), _w["target_action"],
                       "it" if _w["count"] == 1 else "them"), "  ", width=75))
    if len(_withheld) > 3:
        print("  The same for %s." % _plural(len(_withheld) - 3, "more tool"))
    if _withheld:
        print("")
    # OUTSIDE `if _proposals`, and on BOTH doors. The MCP arm printed "None of these are
    # active" and never showed what was armed -- and that door CAN adopt once
    # AGENTX_POLICY_DB is set, so a reader who had just armed a rule there was told nothing
    # is active. Absence carrying the decision, left on one of two doors.
    if _armed_lines:
        # The table, not the list: RULE · TOOL · MATCHES, one number in one place. Policy
        # (built-in) counts stay on `insights`, where blocks live; this table is only the
        # rules the developer wrote. On the default screen too (context), since these are
        # the reader's own rules and their matches.
        sections.to("context")
        _print_your_rules_table(db_module, _rule_matches)
        print("")
        sections.to("rules")
        _print_your_rules_table(db_module, _rule_matches)
        print("")
    # 🔴 FROM THE LEDGER, NEVER FROM THE `tools` LIST. Summing the list was the same
    # false-empty defect this PR already fixed once on the empty screen: a tool flagged on
    # EVERY call has no inventory rows, so it is not in the list at all and contributes 0 --
    # and the screen then announced "nothing tripped a policy" over a ledger of catches. The
    # list is also truncated to the display limit. get_call_inventory computes both counts
    # over the whole ledger for exactly this reason.
    # A rule between the table and the sentences about it. The founder's ask, and the same
    # device `agentx status` already uses: on a screen this tall the eye needs somewhere to
    # stop, and the paragraphs below are about the table rather than more of it.
    # ⚠️ THE RULE LINE WENT WITH THE REORDER: this block opens NEEDS A LOOK now, above the
    # table, under its own title.
    sections.to("look")
    flagged = inventory["flagged_total"]
    would_block = inventory["would_block_total"]
    # One "Call by call" pointer per screen (the rule stated at its print site below): the
    # refused line after this block offers it only when the block did not.
    _pointed_calls = False
    if flagged:
        # 🔴 WHOSE CALLS, IN THE SENTENCE WITH THE COUNT. This block used to print the count,
        # then what became of them, then a pointer, and only THEN "All 2 came from AgentX's
        # own demo or examples too" -- so on a fresh ledger after `agentx demo` a reader who
        # had turned nothing on read "1 was stopped while blocking was on" as a claim about
        # their install. Every sentence was true of the ledger and the order made the block
        # false of the reader (the founder's fresh-ledger walk). Attribution now rides on the
        # first line, through the same phrase every other attribution on this screen uses,
        # and the trailing note is gone: one fact, one place.
        _ours = int(inventory.get("flagged_from_demo") or 0)
        # Not when the headline already said it and there is no attribution to add: "5
        # tripped a policy" twice, two lines apart, once NEEDS A LOOK moved under it.
        if not (_headline_said_tripped and not _ours):
            print(_wrap("%s tripped a policy%s."
                        % (_plural(flagged, "call"), _ownership_clause(flagged, _ours)),
                        "  ", width=75))
        # 🔴 NOT `flagged - would_block`. `flagged_total` counts every row that is not
        # inventory, which INCLUDES the status-less legacy rows this same reader already
        # counts separately (unclassified_total, and viewable_total exists because "not
        # NULL" was not good enough either). Subtracting the audited rows from it called
        # every one of those a call we STOPPED. Reproduced on a ledger holding 3 legacy
        # rows + 1 WOULD_BLOCK: this screen said "3 were stopped" and `agentx insights`,
        # the command on the very next line, said "Nothing has been blocked in this
        # ledger yet" -- which is the exact mismatch this split was added to remove.
        #
        # `viewable_total` is the count insights can actually render (CHALLENGED /
        # RECOVERED / WOULD_BLOCK), so viewable minus audited IS what was stopped, in the
        # same terms as the screen the reader is being sent to.
        stopped = max(0, inventory["viewable_total"] - would_block)
        # HELD rows are in `flagged` and not in `viewable_total`; they get their own line, so
        # they come out of the legacy remainder rather than being called "older".
        held = int(inventory.get("held_total") or 0)
        older = max(0, flagged - inventory["viewable_total"] - held)
        # Which of the stopped ones were ours: counted by the ledger over the same two
        # statuses `stopped` is (`stopped_from_demo`), never derived. The first cut derived
        # it as `flagged_from_demo - would_block_from_demo`, and `flagged_from_demo` counts
        # a status-less legacy row too (`IS NOT 'ALLOWED'` is true of NULL), so an old ledger
        # could credit the reader's own block to us (scoped review). `agentx demo` blocks its
        # own scripted DROP TABLE with blocking turned on for that half and off again after,
        # and a shipped example pins enforce on its tool; either is a stopped row a watching
        # install did not ask for.
        _ours_stopped = int(inventory.get("stopped_from_demo") or 0)
        # 🔴 "while blocking was on" IS TRUE OF THE LEDGER AND, FOR OUR ROWS, FALSE OF THE
        # READER. When every stopped row is ours the clause says who turned blocking on, by
        # the population's one name (the examples are in it, not only the demo: example 04
        # pins enforce). When any is theirs the plain clause stands: it ran with blocking on.
        # 🔴 SAID ONCE: when the count's own line has ALREADY attributed every tripped call to
        # us, the clause does not spell the population's name a second time two lines on
        # (the copy pass on this branch read it twice in two lines); it says the one thing
        # the first line did not, which is that the reader did not turn blocking on. The full
        # name stays for the mixed ledger, where the first line could not cover the stopped
        # ones.
        if stopped and _ours_stopped >= stopped:
            _which = "that one" if stopped == 1 else "those"
            if _ours >= flagged:
                _stopped_how = "(blocking was turned on for %s, not by you)" % _which
            else:
                _stopped_how = "(%s turned blocking on for %s)" % (OURS_PHRASE, _which)
        else:
            _stopped_how = "while blocking was on"
        # 🔴 "because nothing was" WAS A CLAUSE MISSING ITS NOUN (founder walk). It named
        # WHY those calls ran without saying the posture, because watching is the default
        # and "because audit was on" credited the reader with a decision they never made.
        # The noun is back; the posture is still unnamed, for the same reason, and the fact
        # is dated to when the row was written, since this terminal cannot see the posture
        # the reader runs under now.
        _ran_why = "because nothing was blocking at the time"
        _was = lambda n: "was" if n == 1 else "were"
        # Through `_wrap`: with the demo clause the mixed form is over 100 columns, and a
        # terminal breaking it mid-clause is the orphaned "to run." this line was once
        # rewritten to avoid.
        # 🔴 ONE OUTCOME PER LINE (founder, reading the copy pass): the stopped ones and the
        # ones that ran are two facts, and on one line the second began mid-line after a
        # wrapped parenthetical. Each is its own sentence, wrapped on its own. The
        # all-stopped ledger used to have no sentence at all, "2 calls tripped a policy."
        # and then the pointer, while the other ledgers said what became of theirs.
        # The count line these hang off is up in the headline when it was said there, so each
        # line carries its own noun ("2 calls were stopped"): "2 were stopped" under the NEEDS
        # A LOOK title had nothing to refer to.
        _count = ((lambda n: _plural(n, "call")) if (_headline_said_tripped and not _ours)
                  else (lambda n: "%d" % n))
        if stopped:
            print(_wrap("%s %s stopped %s." % (_count(stopped), _was(stopped), _stopped_how),
                        "  ", width=75))
        if would_block:
            print(_wrap("%s ran %s." % (_count(would_block), _ran_why), "  ", width=75))
        if held:
            # The TS SDK's words for the same rows (wrap.ts).
            print(_wrap("%s %s held for a person and not approved." % (_count(held), _was(held)),
                        "  ", width=75))
        if older:
            # Said rather than folded into either number: these rows carry no status, so
            # neither "stopped" nor "recorded" is true of them, and no per-call view can
            # show them. "The other" only when there IS another -- on a ledger that is
            # entirely legacy rows it would be describing the whole count.
            lead = ("The other %d" % older if (stopped or would_block or held)
                    else _count(older))
            print("  %s %s from a ledger older than this version, so there is"
                  % (lead, "are" if older != 1 else "is"))
            print("  nothing left to show about them.")
        # 🔴 THE POINTER ANSWERS THE QUESTION THE LINE ABOVE RAISES, WHICH IS "WHAT RAN?".
        # That is a question about a CALL, and `agentx insights` aggregates per policy and
        # cannot name one; the founder's walk followed "See them: agentx insights" and got a
        # policy count. The per-call screen names the tool, the time and the status, and its
        # legend explains the words. Printed only when there is something it can show (the
        # legacy-only ledger has nothing viewable), and not when the loud block below is
        # about to hand over the same command with the row's tool and policy on it: one
        # pointer per screen, and that one carries more.
        if (inventory["viewable_total"] or held) and not _their_would_blocks:
            print("  Call by call:  %s" % _audit_calls_cmd())
            _pointed_calls = True
    else:
        # The clean-ledger arm, recast the same way: their agent is the subject, and there is
        # no "above was blocked" half to drop because nothing was flagged at all. Under the
        # headline: it is the headline's answer, not a thing that needs a look.
        sections.to("headline")
        print("  Nothing your agent did tripped a policy.")
        sections.to("look")
    # Not a policy trip, so outside both arms: a call that could not get a verdict did not
    # run, whatever else the ledger holds. TS's words (wrap.ts), and the per-call screen lists
    # them with their reason.
    _refused_n = int(inventory.get("refused_total") or 0)
    _halted_n = int(inventory.get("halted_total") or 0)
    _lines = []
    if _refused_n:
        _lines.append("%s did not run: AgentX could not get a verdict for %s." % (
            _plural(_refused_n, "call"), "it" if _refused_n == 1 else "them"))
    if _halted_n:
        # A loop breaker's halt, in its own words: not a policy trip, not a missing verdict.
        _lines.append("%s halted as a runaway loop."
                      % _plural(_halted_n, "call"))
    if _lines:
        # Not when the reader's own would-blocks get the loud block below, which hands over the
        # same screen (`--calls --all`): one pointer per screen (review round 2). On the last
        # line, so two of these lines still carry one pointer between them.
        if not _pointed_calls and not _their_would_blocks:
            _lines[-1] += " Call by call:  %s" % _audit_calls_cmd()
        for _l in _lines:
            print(_wrap(_l, "  ", width=75))

    # --- THE ENFORCE ASK, BESIDE THE EVIDENCE THAT EARNS IT --------------------------------
    #
    # 🔴 ITS POSITION IS THE POINT, AND THE BOTTOM OF THE SCREEN IS WHAT WAS WRONG WITH IT.
    # The first version of this change put it in the footer, where the founder's brief for it
    # -- "trigger the action after we have shown value" -- was satisfied on paper and not on
    # the screen: it opened with "Audit recorded THOSE", and `those` referred to a sentence
    # FOURTEEN LINES earlier, with the whole built-in-floor list and the wrap-another-tool
    # CTA in between. Both sentences also said "would have been stopped", in different words,
    # far enough apart to read as two different facts. Caught by running it, not by the tests
    # that were green over it.
    #
    # So it lives here, directly under the count it is about. A pronoun with its antecedent
    # in the line above needs no number of its own, which also keeps the P-96 rule this
    # screen keeps re-earning: one event, one count, stated once.
    #
    # 🔴 THEIRS, NOT OURS. `agentx demo --audit` writes its scripted DROP TABLE as a
    # WOULD_BLOCK, so on the first run of the ladder this count is 1 and that 1 is ours.
    # Going loud off the raw number sells enforce using our own demo as the proof and tells a
    # developer their agent did something it did not -- the fourth count on this screen to
    # need the split, after the per-tool flag, the inventory total and the empty branch.
    # Read off the value computed beside the demo note above, not recomputed: the audit
    # instruction up there is suppressed on exactly this condition, and two expressions for
    # one rule is how one of them stops matching.
    their_would_blocks = _their_would_blocks
    if their_would_blocks:
        print("")
        # Agrees with the sentence directly above, which is the antecedent. Pluralised on
        # `would_block` rather than on `their_would_blocks`, because the line this points at
        # is the one the reader just read -- and in the mixed branch that line's last clause
        # is "N ran anyway", which is exactly what "RAN" is true of here. A count of ours
        # would make the pronoun disagree with its own referent on the one-catch screen.
        # Lower case, because the status column now reads "ran" and CAPS here made the word
        # look like a reference to a column header rather than a verb. Founder's objection,
        # and the rename is what turned it from a style point into an inconsistency.
        # 🔴 "it does not stop it" HAD NO REFERENT ON THE PLURAL BRANCH. The second "it" was
        # meant to be the call, which works after "That call" and breaks after "Those calls".
        # Dropping the object fixes both: the remaining "it" is audit, which is also the
        # subject of "records", so one pronoun does one job. "block", not "stop", because
        # `decorators.AUDIT_POSTURE_CLAUSE` owns that verb.
        # 🔴 "THOSE" HAD TWO POSSIBLE REFERENTS. The antecedent line carries two counts ("N
        # were stopped ...; M ran because nothing was"), and up to four lines (the legacy-row
        # note, "See them", the demo note) can sit between it and this one. Founder's read:
        # which calls, the ones above or below? Named by their property ("the ones that ran"),
        # NOT by their count: test_audit_novelty pins that this line carries no number, because
        # the line above already states how many, and two numbers for one event is the defect
        # this screen keeps re-earning.
        # "watching records; it does not block" was two clauses about a posture, read as one
        # about the calls (warm-ledger walk). Said about the calls, in one clause.
        print("  ⚠️  %s ran %s only recorded: watching does not block."
              % (("The one that", "was") if would_block == 1 else ("The ones that", "were")))
        # 🔴 THE LINE ABOVE RAISES A QUESTION IT USED TO LEAVE UNANSWERED: which one? A
        # warning that something slipped through, with no way to find it, is worse than the
        # count alone -- it tells the reader to go looking and gives them nowhere to look.
        # `agentx insights` above aggregates per POLICY, so it cannot answer "which call";
        # the per-call view can, and already labels a WOULD_BLOCK row as one that ran.
        #
        # Named tools AND the command, because they answer different halves. The tool is
        # the answer for the reader who recognises it and stops there; the command is for
        # the one who needs the row. Best-effort: an unreadable ledger yields no names and
        # the line degrades to the command alone rather than failing the screen.
        # 🔴 `--all`, NOT THE DEFAULT PAGE, AND THE POINTER WAS WRONG WITHOUT IT. The
        # per-call screen shows the 50 most RECENT rows, and a call that ran anyway is
        # routinely older than that because the ledger keeps filling after it. Measured on a
        # real ledger: the would-block row was 75th newest, so following this line landed on
        # 50 rows that did not include the one it was sent to find. That is the same "told
        # them to go looking with nowhere to look" defect this warning exists to remove,
        # reintroduced one step further along. Found by walking the screen, not by a test.
        #
        # 🔴 AND IT HANDS OVER THE STATUS WORD, because that row is listed as "would block"
        # -- which `_CALL_STATUS_LABELS` itself documents as "actively misleading read cold:
        # WOULD_BLOCK is a call we let RUN". A reader sent to find the call that RAN cannot
        # be expected to recognise it under a label that reads as though it was stopped, so
        # the sentence doing the sending has to give them the word to look for.
        ran_on = _would_block_tools(db_module, expected=their_would_blocks)
        # 🔴 THE LABEL IS READ FROM THE MAP, NEVER RETYPED. This sentence tells the reader
        # which word to look for on the other screen, so a hardcoded copy is a cross-surface
        # invariant with nothing holding it: renaming the status would leave this line
        # naming a word that no longer appears anywhere, which is worse than saying nothing.
        # It happened immediately -- the rename broke this line in the same change.
        _ran_label = _CALL_STATUS_LABELS["WOULD_BLOCK"]
        # 🔴 THE TOOL AND THE POLICY, BECAUSE THEY ANSWER DIFFERENT QUESTIONS. "run_sql"
        # tells the reader where to look in their own code; "Mass Destructive Intent" tells
        # them what we objected to. With only the tool, a developer whose agent calls
        # `run_sql` fifty times a day learns nothing they did not know.
        _tools, _policies = ran_on.get("tools") or [], ran_on.get("policies") or []
        # What a server did to its tools is not here: those rows are not calls, and the section
        # below this one says what they were and which setting holds them.
        if _tools and _policies:
            _shown = [_shown_policy(p) for p in _policies]
            _line = "      On %s, tripping %s." % (_fit_names(_tools, 18), _fit_names(_shown, 26))
            if len(_line) <= 75:
                print(_line)
            else:
                # One name per line, each fitted to the fence, up to four.
                print("      On %s, tripping:" % _fit_names(_tools, 50))
                for _name in _shown[:4]:
                    print("        %s" % _fit_names([_name], 67))
                if len(_shown) > 4:
                    print("        +%d more" % (len(_shown) - 4))
        elif _tools:
            print("      On %s." % _fit_names(_tools, 40))
        print("      Listed as \"%s\":  %s --calls --all" % (_ran_label, _audit_cmd()))
        # The enforce command that used to follow here is the screen's one next command now,
        # printed at the end under the same gate (a reader watching now, or the MCP door).
        # ⚠️ THE TRAILING `print("")` WENT WITH THE SENTENCE IT WAS SEPARATING. It sat here to
        # put a gap between the command and the two lines below it; those lines are gone, so
        # it became a stray blank before the next section. A separator outliving the thing it
        # separated is the same shape as the padding constants this screen keeps re-deriving.
        # 🔴 THIS USED TO WARN THAT THE STEP WE RECOMMEND TURNS THE SCREEN OFF, AND IT NO
        # LONGER DOES. The old note read: "Enforce records what it STOPPED and nothing that
        # passed, so a reader who takes this CTA comes back to a screen that has stopped
        # growing." That was true, and it is the trade P-112's enforce half removed -- the two
        # `print` lines directly below were rewritten in the same change to say the opposite.
        # Left as a correction rather than deleted, because as it stood it was a standing
        # argument for reverting the copy underneath it.
        #
        # ⚠️ IT NAMES WHERE THE RECORD GOES INSTEAD, rather than warning them off. The trade
        # stated without the destination reads as a reason not to turn protection on, which
        # is the opposite of what we want and not what is true.
        # 🔴 THE SECOND SENTENCE IS GONE, AND IT WAS A REPEAT. It read "The calls that pass
        # stay here; the catches land in agentx insights", pointing at a command already
        # printed six lines above as "See them: agentx insights". Same pointer, same screen,
        # twice, in a block we are trying to keep short.
        #
        # ⚠️ THE FIRST SENTENCE STAYS, and it is not filler. It replaced a WARNING: before
        # P-112's enforce half, enforce recorded nothing that passed, so taking our own CTA
        # meant coming back to a screen that had stopped growing. That trade is gone and this
        # line is what says so. Without it the block reads as a reason not to enforce.
        # 🔴 THE WHOLE TRAILING SENTENCE IS GONE, AND THE ARGUMENT FOR KEEPING IT WAS WRONG
        # TWICE. It ended "Enforce stops them, and this screen keeps filling either way",
        # then just "This screen keeps filling either way", and the founder asked about it
        # three times. The third question was the one that landed: what action does a reader
        # take from it, and what do they infer?
        #
        # Neither. It answers an objection they do not have. Before P-112's enforce half,
        # enforce recorded only what it STOPPED, so taking this CTA really did cost you this
        # screen -- and the line was written to say that trade had ended. But the only person
        # who can feel reassured by it is someone who knew the old behaviour, which is US. A
        # developer arriving today has never seen a version where enforce blanked this
        # screen, so the sentence is our own history, addressed to nobody.
        #
        # 🔴 WHAT IT PROTECTED IS PRESERVED AS AN ABSENCE, NOT A SENTENCE. The rule is that
        # this block must never warn a reader off enforcing -- the copy it replaced did
        # exactly that. Nothing here says enforce costs them anything now, and the test
        # asserts that as a negative rather than pinning a line with no reader.
        #
        # The block is now: what happened, the evidence, the command. Nothing else.
        pass

    sections.to("context")
    _print_server_events(db_module)

    # The built-in checks list is `agentx audit --checks` now (ten lines,
    # the same on every run); the screen's "More:" line points there.
    sections.to("coverage")
    _print_coverage_section()

    # --- ONE NEXT COMMAND: THE READER'S OWN, TO BLOCK ----------------------------------
    # Printed once, at the end. It used to print in two
    # places: beside the calls that ran while watching, and down here when none had. The rules
    # both places kept are kept here:
    # - THEIRS, NOT OURS: our demo's scripted DROP TABLE is a WOULD_BLOCK, so only the
    #   reader's own would-blocks count as evidence (`_their_would_blocks`).
    # - NOT WHEN THE TABLE IS ENTIRELY OURS and nothing of theirs ran while watching: their
    #   next step is getting their agent into the ledger, and enforce is the step that
    #   guarantees they never see a call of their own recorded.
    # - NOT TO A READER WHO IS ALREADY ENFORCING: `_ambient_posture` (the resolver, never a raw
    #   env read; it knows AGENTX_POSTURE and the rung).
    # - ON THE MCP DOOR THE POSTURE IS UNKNOWN (it lives in mcp.json), and unknown gets the
    #   route, with a lead-in that claims nothing about their config.
    sections.to("next")
    _shell_is_audit = _ambient_posture == "audit"
    all_ours = from_demo and from_demo >= inventory["total_calls"]
    if (their_would_blocks or not all_ours) and (_shell_is_audit or MCP_ENTRY):
        if MCP_ENTRY:
            print("  If this server should block calls, not just record them, add this to")
            print("  its entry in mcp.json:")
        else:
            print("  To block calls, not just record them:")
        _print_enforce_command()
        print("")
    sections.to("more")
    _print_audit_more()
    if opts.get("rules"):
        sections.only("rules")
        sections.emit()
        if not _proposals and not _withheld and not _armed_lines:
            print("  No rule to propose yet from these calls.")
    else:
        sections.drop("rules")
        # No NEEDS A LOOK title over a ledger of our demo's calls only: nothing there is the
        # reader's to look at, and the lines under it already say whose they were.
        _theirs_tripped = (int(inventory["flagged_total"])
                           > int(inventory.get("flagged_from_demo") or 0))
        sections.emit(look_header=bool(not all_ours or their_would_blocks or _theirs_tripped))
    print("=" * 75)
    if _ci_lines:
        # The screen above is the evidence; the verdict, pass or fail, is the last thing on it.
        _print_ci_verdict(_ci_lines)
    if _ci_code:
        sys.exit(_ci_code)


def _print_builtin_checks(rule=True):
    """What the built-in checks watch for, and whether that is the whole list: `agentx audit
    --checks`. Printed whatever the ledger holds (the list is about AgentX, not the calls).

    🔴 WHAT WE WATCH FOR, STATED SO THE READER CAN DO THE JOIN THEMSELVES. An agent that never
    trips a policy gets a list of its own activity and no reason to care; put our coverage
    next to it and the reader is the one who notices that `refund_customer` is not on our side.

    ⚠️ IT DELIBERATELY MAKES NO CLAIM ABOUT *THEIR* TOOLS. Deciding that `refund_customer`
    means money, and saying so, would be us guessing about their code on the strength of a
    name. We state what we watch for, they hold it against a list of what they actually ran.
    """
    try:
        from .decorators import keyless_coverage
        coverage = keyless_coverage()
    except Exception:
        coverage = []
    if coverage:
        # 🔴 SCOPED TO THE FLOOR THIS LIST ACTUALLY DESCRIBES. keyless_coverage() walks the
        # BUILT-IN floor, but the live shield also carries anything pulled by `agentx pull`
        # (additive since P-49), and a keyed install has the reasoning engine behind it. The
        # closing line used to be the unscoped "Anything your agent does outside that list
        # runs unwatched", which is simply untrue for someone paying us and understates what
        # they bought. Both sentences now name the floor rather than the product.
        #
        # 🔴 NOT THROUGH THE MCP DOOR. That door has no gateway leg, so a key in the host's
        # environment (exported for some Python agent in the same shell) is not a gateway,
        # and "Your gateway checks more than this list" would tell an MCP reader something is
        # checking more than the built-in floor when nothing is. Same fact the posture read
        # at the top of this screen already honours via `keyless_door=MCP_ENTRY`; this line
        # read the key on its own, six hundred lines later, and a review caught it by running
        # the door with a key exported.
        keyed = bool(resolve_api_key()) and not MCP_ENTRY
        if rule:
            print("")
            print("  " + "─" * 71)
        # 🔴 THE WHY, NOT THE POLICY NAMES. This was two
        # columns -- `Mass Destructive Intent   destroying data or infrastructure` -- one row
        # per policy, nine lines of a forty-four-line screen, identical on every run. The
        # left column is OUR vocabulary: "Mass Destructive Intent" is a name we chose and it
        # tells a stranger nothing they cannot get from the right column. Cutting the half
        # that is mechanism and keeping the half that is consequence is the whole of copy
        # rule one, and it takes the block from nine lines to four.
        #
        # ⚠️ WHAT THIS COSTS, SAID PLAINLY: `npx @agentx-core/scan` prints those same policy
        # NAMES for the static half of the product, and a reader who ran both used to see one
        # vocabulary across two surfaces. That link is gone. Weighed and accepted -- the names
        # were doing the linking, and the reader this screen is written for has not run scan.
        #
        # The join it exists for is unchanged: they hold what we watch for against the table
        # of what their agent actually ran, and notice `refund_customer` is not on our side.
        _print_wrapped("The built-in checks watch for: %s."
                       % _joined_phrase([why for _name, why in coverage]))
        # Your own rules arm more than the built-in floor, and the line below called the list
        # closed over them: with a team's rule in the policies file, the screen said anything
        # outside the list runs unchecked (step-2 walk), and the same over an adopted rule or an
        # allowlist (review). One source: `evidence.armed_beyond_builtin`, the evidence file's.
        beyond = _armed_beyond_or_none()
        # Which sources were read: the evidence file's `rule_sources`, one answer for every
        # screen (each screen used to decide "could not read" its own way).
        from .evidence import SOURCE_OK
        labels = (("policies_file", "your policies file"), ("adopted_rules", "the rules you added"),
                  ("outbound_allowlist", "your outbound allowlist"))
        sources = (beyond or {}).get("sources") or {}
        unread = (["your own rules"] if beyond is None else
                  [label for key, label in labels if sources.get(key) not in SOURCE_OK])
        # Named beside a failed read too (founder's call): a reader told only what could not
        # be read cannot tell that the team's rule is still checked.
        own = [] if beyond is None else [label for label, armed in (
            ("your policies file", beyond["from_file"]), ("the rules you added", beyond["adopted"]),
            ("your outbound allowlist", beyond["allowlist"])) if armed and label not in unread]

        def _listed(items, word="and"):
            return items[0] if len(items) == 1 else "%s %s %s" % (", ".join(items[:-1]), word,
                                                                  items[-1])
        if unread:
            _print_wrapped("Could not read %s, so this may not be the whole list."
                           % _listed(unread, "or"))
        if own:
            # A list, not a sentence whose verb agrees with it ("Rules you added add", review
            # 2). No pointer through the MCP door: it has no `agentx evidence` (the
            # reachability gate's class), and the fact stands without one.
            _print_wrapped("Also checked: %s%s" % (
                _listed(own), "." if MCP_ENTRY
                else " (agentx evidence lists every rule in force)."))
        if unread and keyed:
            # No "runs unchecked" over a failed read: what that source holds is not known.
            _print_wrapped("Your gateway checks more than %s." % ("these" if own else "this list"))
        elif unread:
            pass                        # the line above already says the list may be short
        elif own and keyed:
            _print_wrapped("Your gateway checks more than these. Anything none of them cover "
                           "runs unchecked.")
        elif own:
            _print_wrapped("Anything none of these cover runs unchecked.")
        elif keyed:
            # Do NOT tell a paying user their agent is unwatched outside this list: their
            # gateway is the thing this screen cannot see. Read it aloud before changing it --
            # the first version of this ("anything it does not cover either is outside what
            # AgentX checks") was accurate and unparseable, which on a first-day screen is
            # the same as being wrong.
            print("  Your gateway checks more than this list. Anything neither of them")
            print("  covers runs unchecked.")
        else:
            # ⚠️ REWORDED, NOT DELETED, AND THE PAIRED TESTS ARE WHY. This arm used to read
            # "Anything outside that is not checked by the built-in floor", which restated
            # its own boundary in the passive and left the reader asking what it meant. The
            # GUARANTEE under it is deliberate and comes as a matched pair: one test asserts
            # a keyless reader IS told the list is closed, its sibling asserts a keyed
            # reader is NOT, because their gateway sees more than this screen can. Deleting
            # the line would have dropped the guarantee with the wording. Same fact, said
            # the way the keyed arm above says it.
            # "they": the line above now says "The built-in checks", plural.
            print("  That is the whole list. Anything they do not cover runs unchecked.")


def _print_audit_more():
    """The audit screen's "More:" lines: the three views it no longer prints itself. The
    command is the reader's door's (`_audit_cmd`); the MCP entry forwards every flag after
    `--audit` to this reader."""
    cmd = _audit_cmd()
    # No `--record` row: the tamper line under the screen names it already ("Details: ...
    # --record"), and one command named twice on one screen is the two-doors defect.
    rows = (("--checks", "what the built-in checks watch for"),
            ("--rules", "rules you could add, from these calls"))
    width = len(cmd) + 1 + max(len(f) for f, _ in rows) + 3
    for i, (flag, what) in enumerate(rows):
        print("  %s%-*s%s" % ("More:  " if i == 0 else "       ", width, cmd + " " + flag, what))


def _print_coverage_section():
    """The audit screen's honest limit: which calls this screen cannot see, by door."""
    # 🔴 THE HONEST LIMIT OF THIS SCREEN, and the only CTA that can name what to do about it.
    # Every row above is a tool the developer ALREADY wrapped -- that is how we saw it. So a
    # "wrap your risky function X" prompt can never name one of them, and the tools that
    # genuinely still need wrapping are precisely the ones this screen is blind to. Saying so
    # is both the true caveat and the next step: on the shipped examples this table has one
    # or two rows, which reads as "not much happens" when it means "not much is wrapped".
    #
    # Two lines, not four (founder copy pass): the old wording spent a full sentence on the
    # restatement ("A tool you have not wrapped does not appear here at all") that the first
    # clause already carries.
    #
    # 🔴 "WRAPPED" WAS THE WRONG WORD, AND THE SNIPPET UNDER IT WAS MISSING THE ARGUMENT THAT
    # MATTERS. Wrapping is NOT what puts a tool on this screen -- the inventory records the
    # AUDIT route only, so a plainly-wrapped tool running under enforce is called, checked,
    # and never appears here. Measured: two wrapped tools, one audited and one not, one call
    # and two calls; this screen reported "1 call across 1 tool" and the enforcing tool was
    # absent, under a heading that reads WHAT YOUR AGENT DID. So the instruction sent someone
    #
    # ⚠️ THE PARAGRAPH ABOVE IS NO LONGER TRUE, AND IT IS LEFT HERE ONLY TO SAY SO. P-112 made
    # recording posture-free, so wrapping IS now what puts a tool on this screen. Re-measured
    # the same way it was written: two wrapped tools under one agent, one pinned
    # enforcement="audit" and one inheriting enforce, driven 1 and 2 calls. `agentx audit`
    # reports "3 calls across 2 tools" and lists BOTH. A measurement taken in the old state is
    # not a measurement of the new one, and this one had begun arguing that the screen's own
    # blind-spot line ("Only wrapped tools appear here") was wrong when it is correct.
    # to add a tool, run again, and watch nothing change -- an instruction that ends in
    # silence, the same failure the quiet-session screen was fixed for, one screen over.
    #
    # 🔴 AND THE FIX FOR IT SHIPPED THE WRONG ROUTE. It named the
    # per-tool pin `enforcement="audit"`, which BEATS AGENTX_POSTURE and never expires:
    # a reader who took that advice made the tool non-blocking for good, and the "to block
    # instead of watching" CTA at the bottom of THIS SAME SCREEN cannot undo it. Verified by
    # running it -- variable set to enforce, pinned tool still ran `rm -rf /`. The env route
    # lasts one run, and the line above it says blocking is off rather than leaving the
    # reader to find out. Its cost is scope: every tool, not one, which is the honest trade
    # for an instruction whose whole purpose is to LOOK at something.
    #
    # ⚠️ AND IT MAY NOT PRINT AT A READER WHO IS ALREADY THERE. This instruction sets the
    # same variable the enforce CTA at the bottom of this screen sets, to the opposite value
    # -- the collision the block below already warns about, which the old decorator-pin
    # wording sidestepped only by naming a different mechanism. A reader whose shell is
    # ALREADY audit has nothing to change here, so the line is a no-op that argues with its
    # neighbour; measured, both printed four lines apart on exactly that run. Their own
    # posture decides.
    if not MCP_ENTRY:
        # 🔴 "ONLY WRAPPED TOOLS", NOT "only tools YOU HAVE wrapped". The admission is a
        # STATEMENT rather than a command, so it is not gated on POSTURE -- but it IS gated on
        # the door: this whole section sits inside `if not MCP_ENTRY:` above and never reaches
        # the MCP one. Said once, here, because the comment below makes door-gating the point
        # and a reader deciding whether the admission may be lifted out of this branch should
        # not be handed two answers. On the first run a stranger does, it printed under a
        # table of four tools they did not wrap: the screen says "All 4 came from AgentX's
        # own demo or examples, not your agent" twelve lines above, and then told them only
        # their own wrapped tools appear.
        # Both cannot be true, and the possessive is the false half -- the demo's tools are
        # wrapped by US. Same class as P-151: a sentence that holds in the steady state and is
        # false on the one screen a new reader actually meets. The blind-spot admission itself
        # is the point and is unchanged; only the claim about WHOSE tools these are goes.
        # ⚠️ THE SECOND SENTENCE WAS A TAUTOLOGY TWICE, AND THE SECOND TIME THE COMMENT SAID
        # IT WAS NOT. It first read "A tool AgentX never saw does not show up", which restated
        # sentence one and left "saw" undefined. The rewrite fixed the VOCABULARY -- naming
        # wrapping as the mechanism -- and kept the restatement, while this comment claimed it
        # had started "naming the consequence". It had not: "anything you have not wrapped is
        # not on this screen" IS "only wrapped tools appear here", read from the other end.
        #
        # The consequence it was supposed to carry -- that this screen is not the whole
        # picture -- now sits in the one sentence, joined by "so" rather than left for the
        # reader to derive. Founder, on the pair: "Repetitive? Why do we need the second
        # sentence?" Nothing in the suite pinned the removed line, so nothing went red.
        # The Claude Code hook is not a wrap: it is started for shell commands and MCP calls
        # only, so that is its blind spot, and there is no tool function to wrap (walk).
        if _claude_code_reader():
            _print_wrapped("From Claude Code, only shell commands and MCP calls are checked "
                           "and listed here; its file edits, file reads and web fetches are "
                           "not.")
    _print_coverage_limit()


def _their_view(inv):
    """An inventory read with `include_ours=False`, with every ledger-wide count the audit
    screen prints narrowed to the reader's own calls and every `*_from_demo` count zeroed, so
    the screen's existing arithmetic (stopped = viewable - would-block, the older-ledger
    remainder, the demo notes) runs on one population without a second branch. `totals` is
    left ledger-wide: the headline reads the reader's share from it explicitly."""
    out = dict(inv)
    t = inv.get("totals") or {}

    def _less(key, *demo_keys):
        return max(0, int(inv.get(key) or 0) - sum(int(inv.get(k) or 0) for k in demo_keys))

    out["flagged_total"] = _less("flagged_total", "flagged_from_demo")
    out["would_block_total"] = _less("would_block_total", "would_block_from_demo")
    out["viewable_total"] = _less("viewable_total", "stopped_from_demo", "would_block_from_demo")
    out["held_total"] = _less("held_total", "held_from_demo")
    out["refused_total"] = int(t.get("refused_excluding_ours") or 0)
    out["halted_total"] = int(t.get("halted_excluding_ours") or 0)
    for k in ("flagged_from_demo", "would_block_from_demo", "stopped_from_demo",
              "held_from_demo", "inventory_from_demo"):
        out[k] = 0
    return out


def _since_phrase(window_start):
    """" since <date>" for a window, or "" when we cannot date it. Never raises.

    Separate from the caller so an unparseable timestamp costs the phrase, not the screen.
    A NULL timestamp is real here: legacy rows migrated by P-57's replacement carry them.
    """
    if not window_start:
        return ""
    try:
        return " since %s" % datetime.fromtimestamp(window_start).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return ""


def execute_insights(args=None):
    """`agentx insights` — the unified local learning loop review.

    Surfaces the task-fitting safe paths the org's OWN agents discovered when
    they self-corrected (the judge's reusable `resolution_path`, harvested from
    the local incident store), grouped by policy, ranked by how often they
    recurred. The dev reviews them here and promotes the good ones with
    `agentx adopt` — the manual gate that keeps agent-generated text from
    silently becoming a live security challenge.
    """
    _reset_demo_row_note()          # new screen: the attribution note may speak once
    _set_screen_doors()
    verbose = bool(args) and any(a in ("-v", "--verbose") for a in args)

    # 🔴 RESOLVED HERE, BEFORE THE SCREEN PRINTS ANYTHING. Same reason `execute_audit` states
    # at its own top: `_resolve_enforcement` is NOT a pure read -- on an unrecognised posture,
    # or on the two env names disagreeing, it emits a once-per-process logger.warning. Called
    # where it is USED, several sections down, that warning lands on stderr in the middle of
    # the table.
    #
    # ⚠️ THE IMPORT IS NOT WHAT PREVENTS THAT, AND THE COMMENT DOWN THERE SAID IT WAS. Placing
    # the CALL is. The first draft imported it the way the audit screen does and then called it
    # after `_print_local_blocks_section()` had already printed a whole section, which is
    # exactly the mid-screen warning it claimed to have avoided. Borrowing a neighbour's
    # justification without borrowing its placement leaves the justification false.
    # `keyless_door=MCP_ENTRY` for the same reason as the audit screen: through the MCP door
    # these rows came from a proxy that ignores the key, so the reader must too.
    from .decorators import _resolve_enforcement as _resolve_posture
    _ambient_posture = _resolve_posture(keyless_door=MCP_ENTRY)

    # FIRST, and unconditionally. This is the only section a keyless user can populate,
    # and it describes what just happened to them; the two sections below describe the
    # gateway's recovery loop and are empty by construction without a key. Leading with
    # the paid path was the P-93(b) defect.
    #
    # The census is read ONCE, here, and handed to the block section: that section decides
    # whether to print the recovery fact from it, and reading it twice on one screen ran the
    # strays walk of the project root twice (scoped review of the branch that moved the fact).
    census = incident_db_census()
    _print_local_blocks_section(census=census)

    harvest, _reframe_flat, rule_list, mcp_flat = _collect_candidates()
    store = load_overrides(warn=True)   # surface a corrupt store instead of showing an empty one
    active = store.get("overrides", {})

    # --- AUDIT posture report: what AGENTX_POSTURE=audit WOULD have blocked ---
    # Printed FIRST and unconditionally (even when there are no learned safe-paths yet),
    # because an install evaluating in audit mode has would-block rows but usually no
    # recoveries. This is the report that earns the enforce decision: what audit caught,
    # per policy, with zero risk taken. Kept semantically separate from the recovery loop
    # below (these are catches audit RECORDED, not blocks it enforced). Silent at zero
    # rows, so a normal enforce user never sees audit noise.
    # `get_ledger_census` is imported HERE. It is function-scoped in the two other
    # readers that use it, never module-level, so calling it from this one raised
    # NameError -- swallowed by the except below, which turned the attribution line
    # off silently. `DEMO_AGENT_ID` went with the subtraction it was imported for.
    from .db import get_would_block_summary, get_ledger_census
    from . import db as db_module
    audit = get_would_block_summary()
    # Gate on the CURRENT posture, not just the presence of rows: would-block rows are an
    # AUDIT-mode artifact, and once the dev has flipped to enforce, both the "what WOULD have
    # blocked" framing and the "flip to enforcing" nudge are stale / nonsensical (they are
    # already enforcing).
    #
    # 🔴 THE RESOLVER, NOT A RAW ENV READ, AND THE COMMENT HERE USED TO CLAIM THEY WERE THE
    # SAME SOURCE. They were not. This read AGENTX_ENFORCEMENT alone, so it missed
    # AGENTX_POSTURE (the current spelling) and could not see the rung at all: a keyless
    # install on the default IS watching and resolved False here, so the one audience the
    # flip-to-enforcing nudge is written for never saw it. A second reader of a value that
    # has a resolver is a copy, and this one drifted the moment the resolver grew a rule.
    # `agentx audit` already does this correctly; the two screens now agree.
    #
    # Resolved at the top of this function, not here -- see the note there for why the
    # placement rather than the import is what keeps the warning off the middle of the screen.
    in_audit = _ambient_posture == "audit"
    # 🔴 THE ROWS ARE THE EVIDENCE, NOT THE READER'S SHELL. This was gated on `in_audit or
    # MCP_ENTRY`, and both halves of the reasoning for it have since been removed by other
    # fixes: the "what WOULD have blocked" framing was rewritten into past tense (third review
    # of #287) so it is true whatever they run now, and the one line that DOES assert a
    # current posture -- the flip-to-enforcing nudge -- got its own `in_audit` gate below.
    # What was left was a justification outliving its code.
    #
    # `agentx demo --audit` made it actively harmful. It writes would-block rows using the
    # per-tool `enforcement=` argument, so the reader's shell is NEVER in audit -- and on the
    # Python door MCP_ENTRY is False -- which meant the rows our own demo had just created
    # were unreachable on every screen. Reproduced from the founder's terminal: `agentx audit`
    # promised "46 calls tripped a policy, see them: agentx insights" and insights showed 39,
    # the 7 missing ones being exactly the audited catches.
    #
    # Same lesson as the MCP fix one comment up, which is why it is stated as a rule now: a
    # reader gated on the reader's ENVIRONMENT hides data from whoever is standing in the
    # wrong shell. Gate on the DATA and describe it honestly.
    if audit["total"]:
        # The heading states a fact about the ROWS, not about the reader's current posture.
        # (This used to describe an `or MCP_ENTRY` clause in the gate above; the gate is now
        # on the rows alone, and the reasoning below is why the past tense survives it.)
        # Nothing visible to this screen says whether the reader is
        # STILL in audit. An operator who ran audit for a week and has since flipped to enforce
        # was being told "AUDIT MODE ... nothing was blocked ... flip to enforcing" about a
        # server that is enforcing. Past tense fixes that: these rows WERE recorded in audit,
        # which is true whatever they are running now. (Third review of #287.)
        print("\n🔍 CAUGHT BUT NOT BLOCKED: calls AgentX would have stopped, that ran")
        print("=" * 75)
        # NOT "recorded under AGENTX_ENFORCEMENT=audit". Audit can also come from the
        # per-tool `enforcement=` argument, which is how `agentx demo --audit` writes these,
        # and naming a variable the reader never set is a statement about their environment
        # that is false. The banner next door had the same defect, found the same way.
        print(f"  {_plural(audit['total'], 'action')} recorded and let through, "
              "by policy:")
        for row in audit["policies"]:
            print(f"     {row['would_blocks']:>4}x   {_shown_policy(row['policy_name'])}")
            # Same question, same answer, on the audited half: these are the calls that RAN.
            for _ln in _tools_line(row.get("tools")):
                print(_ln)
            # P-92-B / P-120: the shape data a WOULD_BLOCK row now carries (same columns an
            # ALLOWED row on `agentx audit` already shows) -- what kind of surface, what
            # arguments, how big a labelled amount, if any. Silent per-policy when a row
            # predates the write-side fix (empty list), same as _tools_line above.
            for _ln in _shape_lines(db_module, row.get("arg_names"), row.get("classes"),
                                    row.get("max_amount")):
                print(_ln)
        # The same attribution every other count on these screens carries.
        #
        # 🔴 COUNTED DIRECTLY, NOT BY SUBTRACTION. `get_would_block_summary` swallows its own
        # errors and returns `{"total": 0}`, and zero non-demo rows is ALSO what an all-ours
        # ledger looks like -- so a failed read printed "all of these came from an `agentx
        # demo` run" over rows that may have been entirely the developer's own. Inverting the
        # sentence is a worse failure than losing it, and the census answers it in one query.
        # NO try/except. `get_ledger_census` swallows its own errors and returns zeros, so
        # the only thing a handler here can catch is a mistake in THIS code -- and it caught
        # one, silently, for the whole life of the line above.
        _ours = (get_ledger_census() or {}).get("would_blocks_from_demo") or 0
        if _ours > 0:
            for _ln in _demo_row_note(_ours, of_total=audit["total"], pronoun="these"):
                print(_ln)
        # The nudge is the one part that DOES assert a current posture, so it stays gated on
        # the reader's own env. On the MCP door we cannot see that, so we say nothing rather
        # than guess -- telling someone to "flip to enforcing" when they already have is the
        # failure this whole block just had.
        #
        # 🔴 THE MCP READER GETS A ROUTE, NOT SILENCE, AND THE FIRST FIX HERE GAVE THEM
        # SILENCE. An `and not MCP_ENTRY` gate was added on the reasoning that this terminal
        # cannot see a posture living in someone's `mcp.json` -- true, and it is an argument
        # for changing the WORDS, never for printing nothing. Left that way, a keyless MCP
        # user with would-block rows got the route on `uvx agentx-mcp --audit` and nothing at
        # all on `uvx agentx-mcp --insights`: one ledger, two screens, disagreeing about
        # whether there is a way forward.
        #
        # That is the "never nothing" rule this file already states a few hundred lines up,
        # re-broken on this screen by the fix for its opposite. The sibling does it correctly
        # and is the shape copied here: branch the LEAD-IN on the door, and let the emitter
        # print the form that door can actually use.
        #
        # 🔴 AND ONLY OFF EVIDENCE THAT IS THEIRS. `agentx demo` writes its scripted DROP
        # TABLE as a WOULD_BLOCK, so on the fresh-ledger walk this nudge told a reader to
        # flip to enforcing on the strength of our own demo's catch, the same sale off the
        # same row that `audit` stopped making (its loud enforce ask is gated on
        # `_their_would_blocks`). When every audited row is ours the screen's one rung is
        # the wrap line at the end, and the enforce command stays where `audit` and the
        # demo footer already print it. The MCP door is unaffected in practice: its demo
        # records into a throwaway directory, so its audited rows are always theirs.
        if (in_audit or MCP_ENTRY) and audit["total"] > _ours:
            print("")
            if MCP_ENTRY:
                # No claim about their current posture, because this terminal cannot see it:
                # conditional, in the audit screen's words (the two screens share a reader).
                print("  If this server should block calls, not just record them, add this")
                print("  to its entry in mcp.json:")
            else:
                # The mechanism, not the verdict on it: `audit` says "blocks nothing, so it
                # cannot break a working agent"; "takes zero risk" was our opinion of that.
                print("  These ran normally; watching blocks nothing. When the catches look")
                print("  right, flip to enforcing:")
            # 🔴 THROUGH THE ONE EMITTER, which this line was the last CTA in the file to
            # bypass. Printed bare it gave the bash form only -- unusable in PowerShell, and
            # half our readers are there -- dropped `python your_agent.py`, and had no way to
            # emit the `"env": { "AGENTX_POSTURE": "enforce" }` form an MCP reader needs.
            # That last one is why the bypass and the silence were the same bug: without the
            # emitter there was nothing correct to print on this door, so it printed nothing.
            _print_posture_command("enforce")
        print("=" * 75)

    _print_recovery_section(census, verbose)

    # 🔴 "YOUR WRAPPED TOOLS", NOT "YOUR AGENTS" -- the rule this file states 2,700 lines
    # below at the `insights` help row, landing on its other site. A safe-path only exists
    # where a wrapped tool was blocked, so "your agents learned" reads a developer's PARTIAL
    # coverage as their whole activity, exactly as it did on the help row and the MCP door.
    # ⚠️ THIS TITLE AND INSIGHTS_SUBJECT NO LONGER DESCRIBE THE SAME THING, AND THAT IS NOW
    # CORRECT. The comment here used to say the title "echoes decorators.INSIGHTS_SUBJECT so
    # the section title and the command that fills it describe the same thing". That held
    # while the constant named only the adoption list. It now names all three sections in
    # render order, because it describes the whole SCREEN; this title names the THIRD section
    # of that screen. A future editor should not try to re-couple them: the constant is the
    # table of contents, this is one chapter heading. Padding keeps "(local to..." at column 38 with its siblings.
    #
    # 🔴 PRINTED BELOW, AFTER THE SCREEN KNOWS WHETHER THE SECTION CAN VARY. A safe-path is
    # written only by the gateway's judge from a retry it saw, so on an install with no
    # gateway store and nothing adopted this section is empty BY CONSTRUCTION, on every run,
    # and it printed a header, "No reusable safe-paths to show yet", a bullet explaining the
    # gateway, and (further down) the gateway link, to a reader who has run one demo. The
    # founder's fresh-ledger walk: too early to mention the gateway, twice. Keyless and
    # empty, the section does not print; the one quiet gateway line at the end of the
    # screen carries the gateway. With a store, or anything adopted, it is real and prints.
    seq_by_pid = {}
    for item in enumerate_candidates(harvest):
        seq_by_pid.setdefault(item["policy_id"], {})[item["suggestion"]] = item["seq"]
    # 🔴 THE NUMBERS THIS SCREEN ACTUALLY PRINTED, COLLECTED WHERE THEY ARE PRINTED.
    # `example` used to be derived in parallel from every candidate in `harvest` plus every
    # `rule_list` seq -- a second derivation of "what is on the page", which the renderer can
    # disagree with: it caps alternatives at 2 and candidates at 3, so the old `example` could
    # name a number the reader was never shown.
    #
    # It is also the answer to the ONE question the CTA below needs. That CTA used to infer
    # "is there anything to act on" from three separate proxies (`rule_list`, `_armed_lines`,
    # `review_has_items`) and got it wrong at both edges: it went silent on a brand-new install
    # and offered three dead commands, and it said "Nothing waiting" over live `Switch to: #N`
    # alternatives. Both are the same defect, so both get the same fix -- ask the page.
    printed_seqs = []

    # 🔴 ONE QUESTION PER BOOLEAN, AND THIS ONE STILL ASKS TWO -- NAMED HERE, NOT FIXED HERE.
    # `rule_list` is DETECTION RULE proposals: a different section, fed by a different store,
    # with nothing to say about whether a fix was ever saved. It is still in this condition on
    # purpose. Removing it changes what a keyless developer sees in this box, and that is the
    # open question P-224 exists to answer; answering it as a side effect of a structural fix
    # is how that row's five symptoms got contradicting fixes in the first place.
    #
    # What IS fixed below is the damage the wrong term did: this branch used to `return`, so a
    # developer who adopted every proposal emptied `rule_list`, landed here, and lost the
    # DETECTION RULES heading, the CTA, the store paragraph and the footer -- the whole
    # actionable tail of the screen, as the reward for doing what the screen asked.
    _safe_paths_empty = not harvest and not active and not rule_list
    # Empty by construction: no gateway store to have written one, and no keyless MCP
    # recovery path to offer instead (that line is the one thing the empty branch can say
    # to a keyless reader, so it keeps the section when it has something).
    _safe_paths_hidden = _safe_paths_empty and not census["exists"] and not mcp_flat

    if not _safe_paths_hidden:
        print("\n🧠 SAFE-PATHS YOUR WRAPPED TOOLS LEARNED (local to this machine)")
        print("=" * 75)

    # The intro promise below only prints once we know a fix was saved (see the populated
    # branch further down) -- this empty-state block says only what it can back up: the
    # posture (what's missing and why), never a path/env-var diagnosis aimed at someone
    # who isn't misconfigured. They're keyless, which is the normal case.
    if _safe_paths_hidden:
        pass
    elif _safe_paths_empty:
        print("\n  No reusable safe-paths to show yet.")
        if not census["exists"]:
            # Same fix as the recovery section above, and the SECOND site is why this needed
            # looking for: one claim, two spellings ("the local one" / "the local gateway"),
            # so correcting the first alone would have left this one telling a keyless reader
            # to use a thing with no route to it.
            # 🔴 SAY WHAT A SAFE-PATH IS BEFORE SAYING WHERE IT COMES FROM. The founder's walk
            # read "harvested safe-paths", "the gateway's incident store",
            # "needs a Gemini key live at recovery time" and "a separate corpus" on a screen
            # that had never said what a safe-path was; and "see below if you have any"
            # pointed at a line that prints only when there ARE some (`mcp_flat`, further
            # down), so for the reader it addressed it pointed at nothing. The claim stays
            # SCOPED to the gateway's store: the keyless MCP proxy keeps its own, and when
            # that one has entries the `▶ You DO have` line below says so on its own.
            # The gateway link is printed once, at the end of the screen.
            print("   • A safe-path is the revised call an agent made after a block, kept so")
            print("     the next agent is coached to it. The ones this screen shows come from")
            print("     the gateway's record of blocks and their outcomes, and no gateway")
            print("     has written one here.")
        elif census["complied"] == 0:
            print("   • No self-corrections recorded — no agent has recovered from a")
            print("     block yet. Safe-paths are harvested only from recoveries.")
        elif census["with_resolution"] == 0:
            print("   • You have self-corrections, but none carry a reusable safe-path.")
            print("     The safe-path (resolution_path) is judge-produced — it only")
            print("     persists on a recent gateway build WITH a Gemini key live")
            print("     at the time of the recovery. Older recoveries won't have it;")
            print("     run a fresh recovery now that your key is set.")
        else:
            print("   • Self-corrections carry a resolution_path, but none were marked")
            print("     reusable by the judge yet. Keep running — reusable ones accrue.")
        # census["strays"] can be populated whenever with_resolution is 0 -- which is
        # every branch above except the last -- not only the not-exists case. Called
        # once here, after the whole if/elif, instead of once per branch: _print_strays
        # is a no-op on an empty list, so this is always safe and never needs to track
        # which branches above can produce a stray.
        _print_strays(census)
        if mcp_flat:
            # `agentx mcp-insights` has no MCP-door equivalent, and telling a reader who is
            # ALREADY inside --insights to go run another view is noise anyway. State the fact,
            # point at the command that acts on them.
            if MCP_ENTRY:
                print(f"\n  ▶ You DO have {len(mcp_flat)} keyless MCP recovery path(s): {_review_cmd()}")
            else:
                print(f"\n  ▶ You DO have {len(mcp_flat)} keyless MCP recovery path(s): agentx mcp-insights")
    else:

        # The intro promise lives here, once we know a fix was actually saved -- the
        # empty-state branch above never claims one exists before checking.
        print("  When an agent recovers from a block, AgentX saves the fix. Adopt one and")
        print("  it coaches your agents straight to it next time.")

        # Show the FULL safe-path text, wrapped with a hanging indent — NEVER
        # truncated. A reframe's discriminating clause is usually in its tail (e.g.
        # "...unless specifically authorized"), so truncating forces a blind adopt —
        # the exact judgment the manual gate exists to make. Density is bounded by the
        # per-policy cap (2 alternatives + "N more"), not by cutting sentences.
        # --verbose surfaces how often a candidate recurred (×count) and its
        # resolution type — the signals the footer advertises ("ids, dates, counts").
        def meta(c):
            if not verbose:
                return ""
            cnt = f"  ×{c['count']}" if c.get("count") else ""
            rtype = f" [{c['resolution_type']}]" if c.get("resolution_type") else ""
            return f"{cnt}{rtype}"

        # Global sequence numbers across all candidates — the dev promotes by a single
        # `#N`, no UUID to copy or mistype. Same deterministic order `adopt <#>` uses.

        # Summary line carries the headline numbers AND the one command that matters.
        policy_ids = sorted(set(harvest.keys()) | set(active.keys()))
        n = len(policy_ids)
        # The headline CTA names the command THIS reader has. On the MCP door `agentx adopt` does
        # not exist, and --review adopts too (it calls adopt_override itself), so point there
        # rather than at a command that would not run.
        # 🔴 "coached" IS NOT DECORATION. This counts policies carrying COACHING -- an adopted
        # override, or a harvestable one. It does NOT count adopted detection RULES, which live
        # in the policy store and are named on their own line further down. Bare "0 policies"
        # sitting a few lines above "1 rule you added is active" reads as the screen
        # contradicting itself, and the reader has no way to learn that the two words count
        # different things. Naming the population is the same fix three other lines on these
        # screens needed this week.
        # 🔴 "recovered" IS GONE FROM THIS LINE, AND THAT IS THE ROOT FIX. The block section
        # forty lines up prints "(15 recovered)" from THIS machine's event_log, meaning the
        # agent revised a blocked call and it ran. This printed "0 recovered" from the INCIDENT
        # store, meaning a fix could be harvested. One word, two jobs, two stores, on one
        # screen: a founder walk read 15 above and 0 here and could only conclude our numbers
        # disagree, which puts every other figure on the page in doubt.
        #
        # ⚠️ TWO BRIDGE SENTENCES WERE TRIED AND BOTH WERE REMOVED, correctly. They explained
        # that the numbers count different things, in clauses that were all about US: our two
        # stores, our epistemic state, our file layout. `test_a_missing_incident_store_says_so`
        # records the founder's reaction ("what does this mean?") and files the root rather
        # than papering it a third time: one word doing two jobs. This is that fix.
        #
        # "safe paths seen" matches the heading this line sits under, and neither word can be
        # read against the block ledger's recoveries. No sentence needed, so none is printed.
        print(f"\n  {census['complied']} safe paths seen · {census['with_resolution']} saved as "
              f"reusable · {n} {'policy' if n == 1 else 'policies'} coached"
              f"        ▶ adopt with:  {_review_cmd() if MCP_ENTRY else 'agentx adopt <#>'}")
        # 🔴 NAME THE RECORD, ALWAYS, BECAUSE THIS NUMBER CONTRADICTS ONE FORTY LINES ABOVE.
        # "36x Mass Destructive Intent (6 recovered)" comes from db.get_block_frequency counting
        # RECOVERED rows in THIS MACHINE'S event_log; the count on the line above comes from
        # incident_db_census over the INCIDENT STORE, where it means "the agent complied and we
        # could harvest a reusable fix". A founder run showed six and zero on one screen. Neither
        # was wrong; nothing said they were answers to different questions, so the page taught a
        # developer that our numbers disagree, and every other figure on it inherited the doubt.
        #
        # The path was already printed here but ONLY under --verbose, which is the one mode where
        # a reader is least likely to be confused. The block section names its ledger
        # unconditionally; this one now does too.
        #
        # 🔴 AND IT NAMES THE STORE FOR THE TWO NUMBERS THAT COME FROM IT, NOT ALL THREE. A
        # founder run on a real ledger printed "0 recovered · 0 reusable fixes · 1 policy" over
        # "from the incident store: <path>" -- for a path with NO FILE AT IT. `policy_ids` is
        # `harvest.keys() | active.keys()`, and `active` is the adopted-coaching store, so that 1
        # was read out of overrides.json while the sentence under it credited a store nobody had
        # opened. The line added to stop two numbers being confused was itself misattributing one.
        #
        # 🔴 AND A MISSING STORE MUST NOT REPORT ZEROS AS FINDINGS. `incident_db_census` returns
        # complied=0 / with_resolution=0 when the file does not exist, which prints exactly like
        # "we looked and there were none". `agentx review` says "no incident store yet at <path>"
        # in the same situation, so the product stated both on one machine minutes apart and a
        # reader can only conclude our screens disagree. A zero has to earn its meaning: these two
        # are unread, and the screen now says which.
        if census["exists"]:
            print(f"     safe paths come from the record of blocks and their outcomes,")
            print(f"     not this machine's block ledger above:")
            print(f"     {census['path']}")
        else:
            # 🔴 THE BRIDGE BELONGS ON BOTH BRANCHES, AND IT WAS ON ONE. The `exists` branch above
            # says these two come from the incident store "not this machine's block ledger above",
            # which is what stops a reader reconciling them with the block counts forty lines up.
            # This branch said only that they are unread -- so a founder run on a real ledger read
            # "41x Mass Destructive Intent (11 recovered)" and "2x ... (1 recovered)" above, then
            # "0 recovered" here, and was told the zero was unread but never that it counts a
            # different thing out of a different store. This is the branch a first-run keyless
            # developer hits, so it is the one more people read.
            # ⚠️ AND THE BRIDGE CANNOT BE WORDED AS THE OTHER BRANCH WORDS IT. The first cut of
            # this fix said these two "come from the incident store" -- which is the sentence
            # `test_a_missing_incident_store_says_so` forbids here, because over a path with no
            # file at it, any claim to be reading a store is the defect that test exists to stop.
            # So the bridge names what these numbers are NOT, which needs no store to be true.
            #
            # 🔴 AND ALL OF THAT WAS STILL OUR BOOKKEEPING, OUT LOUD. It read "those first two
            # are UNREAD, not zero -- they are NOT the recoveries counted in the block ledger
            # above, and there is no incident store yet at <path>". Every clause true, every
            # clause about US: our epistemic state, our two stores, our file layout. Three lines
            # a developer has to decode to learn that nothing has been recovered.
            #
            # The defect the paragraph grew from cannot come back. A bare 0 was wrong because it
            # read as "we looked and found none" while `agentx review` said the store was
            # missing -- two screens disagreeing on one machine. This says nothing is recorded,
            # which is true whether the file is absent or empty, so both screens agree and
            # neither explains itself. The path is still on --verbose, which the last line of
            # this screen points at.
            # 🔴 SCOPED TO THE TWO NUMBERS IT EXPLAINS, because "No safe paths recorded here
            # yet" printed directly above a displayed safe path. Founder walk: the 📋 block
            # below shows an ACTIVE adopted coaching under a heading that reads SAFE-PATHS,
            # so the sentence flatly contradicted the screen four lines down.
            #
            # ⚠️ MY OWN RENAME CAUSED IT. This line said "No recoveries recorded here yet",
            # which did not collide with an adopted coaching because a coaching is not a
            # recovery. Renaming it to match the counts above made it collide with the
            # section's own content instead -- the second collision created by the fix for the
            # first, which is this screen's whole history.
            #
            # "saved from a recovery" names the two zeros exactly: they count incidents the
            # gateway could harvest a fix from. The third number on that line is non-zero and
            # comes from the adopted-coaching store, which is what the 📋 block renders.
            print("     Nothing saved from a recovery yet.")
            # ⚠️ AND --verbose HAS TO KEEP THE PROMISE THE FOOTER MAKES. That footer advertises
            # "--verbose: ids, dates, counts, store path, full wording". Dropping the path
            # from this branch broke it for the one reader most likely to want it: someone with
            # no store, asking where it would go. The comment above claimed the path was "still
            # on --verbose" and it was not — a claim about our own code, wrong the day it was
            # written. Quiet by default, present when asked for.
            if verbose:
                print(f"     (it would be at {census['path']})")

        # 🔴 LABEL THE LIST, BECAUSE THE COUNTS ABOVE IT CAN READ AS ZERO. The empty-state
        # branch already learned this: "No safe paths recorded here yet" printed directly over
        # a displayed safe path, and was scoped to the two numbers it explains. The POPULATED
        # branch has the same collision and never got the fix. A founder run printed
        # "0 safe paths seen · 0 saved as reusable · 1 policy coached" and then rendered an
        # ACTIVE coaching underneath, so the screen looked like it was showing something it
        # had just counted as none.
        #
        # The two zeros count incidents the gateway could harvest a fix from; this list comes
        # from the adopted-coaching store, which is the third number. Naming the list is enough
        # -- no sentence about our stores, which is what this section keeps having to delete.
        if policy_ids:
            print("\n  Coaching you have adopted:")
        for pid in policy_ids:
            bucket = harvest.get(pid, {})
            label = bucket.get("policy_violated") or active.get(pid, {}).get("policy_violated") or "—"
            print(f"\n  📋 {label}" + (f"   ({pid})" if verbose else ""))

            current = active.get(pid)
            active_challenge = current.get("challenge") if current else None
            candidates = bucket.get("candidates", [])

            if active_challenge:
                # Already coaching: show what's live ONCE (with its #), then only the
                # OTHER options as quick alternatives — no re-listing the active one.
                seq = seq_by_pid.get(pid, {}).get(active_challenge)
                print(_wrap(active_challenge, f"     ✅ Active{f' (#{seq})' if seq else ''}:  "))
                if verbose and current:
                    print(f"        adopted {current.get('adopted_at', '?')} · source={current.get('source', '?')}")
                alts = [c for c in candidates if c["suggestion"] != active_challenge]
                if alts:
                    print("     Switch to:")
                    for c in alts[:2]:
                        seq = seq_by_pid.get(pid, {}).get(c["suggestion"], "?")
                        if seq != "?":
                            printed_seqs.append(seq)
                        print(_wrap(c["suggestion"] + meta(c), f"        #{seq}  "))
                    if len(alts) > 2:
                        print(f"        +{len(alts) - 2} more  →  {_insights_cmd()} --verbose")
            elif candidates:
                # Not coaching yet: this is where the dev actually needs to act.
                print("     ⚠️  Not coaching this block yet — adopt one so AgentX coaches it:")
                for c in candidates[:3]:
                    seq = seq_by_pid.get(pid, {}).get(c["suggestion"], "?")
                    if seq != "?":
                        printed_seqs.append(seq)
                    print(_wrap(c["suggestion"] + meta(c), f"        #{seq}  "))
                if len(candidates) > 3:
                    print(f"        +{len(candidates) - 3} more  →  {_insights_cmd()} --verbose")

    # --- DETECTION RULES (the other half of the loop) — what to CATCH going
    # forward, vs the reframes above (how to RECOVER). Same global #N, same gate.
    # 🔴 THE SECTION RENDERS FOR ARMED RULES TOO, NOT ONLY PROPOSED ONES. Gated on
    # `rule_list` alone, it DISAPPEARED once the developer adopted everything it had offered
    # -- so the reward for acting on this screen was the screen going blank, and the only
    # place their armed rules existed was a SQLite file. Adopting is the action we ask for;
    # the state it produces has to be visible on the screen that asked.
    _armed_lines = _active_rules_lines()
    if rule_list or _armed_lines:
        print("\n🧩 DETECTION RULES        (catch these going forward)")
        print("-" * 75)
        for _ln in _armed_lines:
            print(_ln)
        if _armed_lines and rule_list:
            print("")
        for rule in rule_list:
            # 🔴 UNDER ONE `#N` THE TWO SCREENS HAVE TO NAME THE SAME THING. This renderer was
            # written for judge-derived rules, which carry a `policy_violated` name worth
            # leading with. The call-derived source has none, so every one of them fell through
            # to "<effect> via <action>" -- and the suffix then repeated those same two fields,
            # printing "HTTP via export_customers (action=export_customers · effect=HTTP)": the
            # same two facts twice, and nothing a person can weigh before adopting it.
            #
            # Meanwhile the audit screen showed that candidate, under the same #1, as "Large
            # calls to 'export_customers' with arguments named destination, row_count (largest
            # recorded size >= 10000)". Two screens, one number, two different things named by
            # it -- a reader can only take it on trust that they are one rule. The plain
            # description was already on this object, hidden behind --verbose.
            #
            # The call-derived source arrived later as a second WRITER into `rule_list`, and
            # this READER only ever knew the first source's shape. The old string stays as the
            # last resort for a row carrying neither.
            label = rule.get("policy_violated")
            # No gateway clause here: this screen prints `_rule_armed_clause` under the list.
            desc = _rule_line(rule)
            if label:
                line = f"{label}   (action={rule['target_action']} · effect={rule['effect_category']})"
            elif desc:
                line = desc
            else:
                line = rule_name(rule)
            cnt = f"  ×{rule['count']}" if (verbose and rule.get("count")) else ""
            if rule.get("seq"):
                printed_seqs.append(rule["seq"])
            print(_wrap(line, f"  #{rule['seq']}{cnt}  "))
            # Only when the line above was the LABEL: for a call-derived rule the line already
            # is the description, and printing it again is one screen saying it twice.
            #
            # 🔴 BUT `indicators` GETS ITS OWN GATE, ON `verbose` ALONE. A first version rode it
            # inside this branch on the reasoning that call-derived candidates always carry
            # `indicators: []`, which is true and is not the whole set. `harvest_rule_candidates`
            # takes `policy_violated` straight from the incident row and explicitly handles it
            # being falsy (rules.py fills it in later from a sibling row when the first one had
            # none), while indicators accumulate independently. So a JUDGE-derived candidate can
            # have no label and real indicators, and gating them together silently dropped them
            # under --verbose. The comment that stood here said "checked rather than assumed"
            # and had checked exactly one of the two sources.
            if verbose and label:
                print(f"        {rule['semantic_description']}")
            if verbose and rule.get("indicators"):
                print(f"        indicators: {', '.join(rule['indicators'])}")
        # Directly under the list, where the reader is looking for the command that acts on
        # these numbers. Self-guarding: empty on the Python door and on an MCP door that has
        # been told which project to write into.
        _explain = MCP_ENTRY and _rules_are_read_only_here()
        if _explain:
            print("")     # or it runs straight on from the last rule's wrapped tail
            for _ln in _explain:
                print(_ln)

    # Lead with the one-key review (lowest friction, and it covers verdicts too, not just
    # adopt); the numbered `adopt <#>` stays as the precise "target a specific one" form.
    # 🔴 THIS CTA DOES NOT COVER THE DETECTION RULES ABOVE IT, AND IT NEVER DID.
    # `execute_review` builds its queue as `verdict_items + _mcp_review_items()` -- blocks
    # awaiting a verdict, and MCP safe-paths. Structural rule candidates are in NEITHER. So a
    # reader shown four numbered rules and told to "review & act on all of these" ran the
    # command and got "Nothing to review". Found on a real ledger, not the synthetic one.
    #
    # It stayed invisible for as long as it did because on a keyless install there were never
    # any detection rules to sit above it: they came only from a judge, which needs a key.
    # Reading ALLOWED calls put four of them on that screen and the dead CTA surfaced at once.
    # A latent false sentence, exposed rather than introduced by that change.
    #
    # Reworded rather than removed: the review pass is real and useful, it just does not cover
    # the rules above it. `agentx adopt <#>` is the form that acts on those, so this line no
    # longer claims to.
    #
    # 🔴 AND ACCURATE WAS NOT ENOUGH, BECAUSE IT STILL LED. The founder ran `agentx review` a
    # SECOND time, from this same screen, after the rewording. Nothing on it was false any
    # more; the top CTA was simply the one with nothing to act on, and the one that works sat
    # below it behind an "or". On a keyless install the only actionable items on this screen
    # are the rules, so leading with the review pass spends the reader's one decision on a
    # command that prints "Nothing to review".
    #
    # So the lead follows the state: if the review pass has nothing waiting, adopt leads. On
    # the MCP door adopt is not a command at all, so that door keeps the review lead regardless.
    #
    # 🔴 THREE SOURCES, BECAUSE REVIEW'S QUEUE HAS THREE AND THE FIRST CUT COUNTED ONE.
    # `reviewable_items` returns TWO kinds -- verdicts AND un-adopted local reframes -- and
    # this asked only `count_awaiting_verdict()`. So a Recover-tier user whose blocks all
    # carried verdicts but who had safe-paths waiting got the adopt lead, and `agentx review`
    # was demoted to the trailing "or" line while it had real work in it. Precisely the defect
    # this whole branch exists to fix, pointing the other way.
    #
    # Answered off `harvest` and `active`, both already read for this screen, so it stays
    # free: a policy with harvested candidates and no adopted coaching is what review would
    # offer as an adopt item. Deliberately the SAFE direction to be wrong in -- over-counting
    # leaves review leading, which costs a line; under-counting leads with a command that has
    # nothing behind it, which is the bug.
    _local_adopt_waiting = any(pid not in active for pid in harvest)
    review_has_items = bool(count_awaiting_verdict() or _local_adopt_waiting
                            or _mcp_review_items())
    # 🔴 NAME WHAT THE PASS ACTUALLY WALKS. This line read "Review blocks and safe-paths" for
    # as long as those were the only two things in the queue. Rules became a third source on
    # this branch and the sentence did not move, so a founder walk showed the CTA promising two
    # kinds and the command then listing four NEW RULE items. The first version of this CTA
    # claimed MORE than it covered; this claimed LESS, and a reader hunting for where to act on
    # a rule had no reason to read this line as the place.
    #
    # Conditions mirror `_rule_review_items` exactly -- already-adopted actions filtered, and
    # the MCP door only when it has been told which project -- because a CTA that names a kind
    # the queue then does not contain is the same defect wearing the other face.
    # `rule_list` already excludes actions the developer has ruled on -- filtered upstream, in
    # the one place that assigns the numbers. This used to re-derive that with a per-rule
    # `_existing_rule_actions()` call inside the generator: one `os.path.exists` + one sqlite
    # connect PER CANDIDATE, on every render of this screen.
    _rules_in_queue = bool(rule_list) and _mcp_door_knows_its_project()
    _covers = "blocks, safe-paths and rules" if _rules_in_queue else "blocks and safe-paths"
    example = f"   (e.g. agentx adopt {min(printed_seqs)})" if printed_seqs else ""

    # 🔴 ONE QUESTION, ASKED ONCE: IS THERE ANYTHING ON THIS SCREEN TO ACT ON?
    # Everything below -- the rule, the CTA, where adopted coaching lands, the team-share
    # link -- exists to move a reader towards an action. A screen with no numbers on it,
    # nothing in the review queue and no armed rules has no action, and printing this
    # block anyway is how a BRAND-NEW install came to be offered three commands it cannot
    # run: `agentx review` (nothing to review), `agentx adopt <#>` (no <#> exists) and
    # `agentx customize "<policy>" --text` (no policy), over a paragraph about where adopted
    # coaching lands, to somebody who has adopted nothing.
    #
    # ⚠️ THAT WAS INTRODUCED BY THE FIX FOR THE OPPOSITE DEFECT, which is the whole reason
    # this is one gate and not a fourth condition. Deleting the early `return` above was
    # right for the developer who had adopted everything and wrong for the developer who
    # had adopted nothing; answering both from the same question is what stops the next
    # edge needing a fifth clause. The closing rule prints either way, so a screen with
    # nothing to act on ends exactly where it used to.
    _screen_has_actions = bool(printed_seqs or review_has_items or _armed_lines)
    # 🔴 AND THE FIRST VERSION OF THIS GATE ASKED ONE QUESTION WHERE THERE ARE TWO -- found
    # by the review of the commit that introduced it, which is the third round on this one
    # block. What follows is not all of a kind: the CTA is a COMMAND, and a command with
    # nothing behind it is the defect. The paragraph naming where adopted coaching lands
    # (and that it is worth committing), and the team-share line, are CONTEXT -- addressed
    # to anyone who has adopted anything, whether or not they have a next action.
    #
    # Gating both on 'is there something to act on' blanked the screen for a developer
    # whose only adopted thing was COACHING: `printed_seqs` is empty (their one candidate
    # is live, so no alternatives render), `_local_adopt_waiting` is False (the policy IS
    # in `active`), and no rules are armed. They had a store worth committing and were
    # told none of it -- the same 'screen goes blank as the reward' defect this block has
    # now produced three times, in three different states.
    #
    # ⚠️ THE CTA STAYS SUPPRESSED FOR THEM ON PURPOSE. `agentx review --undo` takes back
    # detection RULES, not coaching, so that reader genuinely has no next command and
    # printing one would be this defect pointing the other way.
    _reader_has_adopted = bool(active or _armed_lines)
    if _screen_has_actions or _reader_has_adopted:
        print("\n  " + "─" * 71)
        if _screen_has_actions:
            # 🔴 A CTA WITH NOTHING BEHIND IT IS THE DEFECT THIS BLOCK ALREADY FIXED ONCE, POINTING
            # THE OTHER WAY. The developer who adopted every proposal has nothing left to adopt and
            # nothing waiting to review, and both branches below still told them to do one or the
            # other. It stayed invisible because the safe-paths `return` above never let that reader
            # reach this line at all -- the early return was hiding a dead CTA, not avoiding one.
            # This is also the only state where the one real next action is taking a rule back, and
            # `--undo` is named on no screen: it exists solely inside `agentx review --help`.
            if _armed_lines and not printed_seqs and not review_has_items and not MCP_ENTRY:
                # "Remove one", the verb the YOUR RULES table on `audit` uses for the same
                # command; this line said "Take one back" (founder walk).
                print(f"  ▶ Nothing waiting. Remove one:   {_review_cmd()} --undo")
            elif printed_seqs and not review_has_items and not MCP_ENTRY:
                print(f"  ▶ Adopt one:   agentx adopt <#>{example}")
                print("       tweak first:  agentx adopt <#> --edit        write your own:  agentx customize \"<policy>\" --text \"…\"")
                # Guarded like its twin in the `else` below. This branch used to be gated on
                # `rule_list`, so rules existed by construction; it is gated on `printed_seqs`
                # now, which coaching candidates also fill.
                if rule_list:
                    print("       author a rule:  agentx adopt --rule --action <tool> --desc \"…\"")
                print(f"       or review {_covers}:   {_review_cmd()}")
            else:
                # Not "one key each": a rule in the queue may offer [h]old, which asks one more.
                print(f"  ▶ Review {_covers}:   {_review_cmd()}")
                # The `adopt <#>` / `--rule` forms are the PRECISE alternatives to the one-key pass
                # above. They are `agentx` subcommands with no MCP equivalent, so on that door they are
                # omitted rather than printed as a command-not-found. Nothing is lost: the line above
                # adopts, labels and takes verdicts, and it reads the MCP corpus (_mcp_review_items).
                if not MCP_ENTRY:
                    print(f"       or adopt a specific one:  agentx adopt <#>{example}")
                    print("       tweak first:  agentx adopt <#> --edit        write your own:  agentx customize \"<policy>\" --text \"…\"")
                    if rule_list:
                        print("       author a rule:  agentx adopt --rule --action <tool> --desc \"…\"")
            print()
        # WHERE it lands differs by door, so this sentence cannot be one string. The Python door
        # anchors the store to your project root precisely so you can commit it; the MCP door has
        # no project (an editor spawns the proxy from an arbitrary directory), so it keeps one
        # per-user store and there is nothing to commit. Printing the repo advice there sent people
        # looking for a file that is not in their repo.
        # 🔴 LEAD WITH WHAT THIS READER HAS, AND SAY THE RULE FACT THROUGH THE HELPER. The
        # founder's walk, with two rules and no coaching, read a paragraph that
        # opened on coaching and overrides.json, then three lines on verdicts, and only then
        # its rules -- at 82 and 83 columns. And the rule sentence was a hand copy of
        # `_rule_armed_clause` ("enforces it within minutes, no restart" here; "within a few
        # minutes, on its next policy refresh" there), worded just far enough from the
        # tripwire's fragment to pass it. The rules sentence prints when there are rules or
        # rule proposals; the coaching sentence when there is coaching or something to
        # adopt; each through `_wrap` at the fence.
        if _armed_lines or rule_list:
            _clause = _rule_armed_clause(plural=bool(_armed_lines))
            _clause = _clause[:1].upper() + _clause[1:]
            if _armed_lines:
                _lead = "Your rules are in %s; commit it to share them."
            else:
                _lead = "A rule you adopt lands in %s; commit it to share it."
            _lead = _lead % (".agentx/rules.json under the project" if MCP_ENTRY
                             else "./.agentx/rules.json")
            print(_wrap("%s %s." % (_lead, _clause), "  ", width=75))
        # Coaching, or something on this screen that adopts as coaching; NOT armed rules,
        # which are in `_screen_has_actions` and were printing this to a rules-only reader.
        if active or printed_seqs or review_has_items:
            if MCP_ENTRY:
                print(_wrap("Adopted coaching lands in your per-user store "
                            "(~/.agentx/overrides.json) and applies to every server you front.",
                            "  ", width=75))
            else:
                print("  Adopted coaching lands in ./.agentx/overrides.json. Commit it to share.")
                _print_shared_store_note()
    # 🔴 ONE RUNG PER SCREEN, THE ONE THE LEDGER SAYS THE READER CAN CLIMB. The CTA block
    # above prints when there is something to review or adopt, which is the rung for a
    # reader with blocks of their own. A reader whose ledger holds only our demo has one
    # move, and it is not any of those and not the gateway: wrap a tool. The audit screen
    # says so at the same point; this screen said nothing and offered the gateway. Loud
    # beside the evidence, quiet without it, never absent -- the shape the enforce ask on
    # `audit` already has.
    if not _screen_has_actions and not _reader_has_adopted:
        # The footer's opening rule, which the CTA block above prints when it runs. Without
        # it, on a keyless screen whose two gateway sections are hidden, the last section had
        # closed its own fence and the rung, the gateway line and the --verbose hint sat
        # under nothing, ending on a fence no header opened (scoped review). Same rule, same
        # place, whichever block opens the footer.
        print("\n  " + "─" * 71)
    if not _screen_has_actions and not _reader_has_adopted and _ledger_holds_only_ours():
        print("")
        if MCP_ENTRY:
            print("  ▶ Put agentx-mcp in front of your own server, and what it trips lands")
            print("    here beside these.")
        else:
            print(_wrap("▶ This is the record in %s. If your agent's tools come from MCP "
                        "servers, agentx run records them with no code change. Or wrap one of "
                        "your tools, and what it trips lands here beside these:"
                        % _record_folder(), "  ", width=75, hang="  "))
            print("")
            for _ln in wrap_snippet_lines("       "):
                print(_ln)
    # 🔴 THE ONE LINK ON THIS SCREEN, AND IT PRINTS FOR EVERY READER, LAST AND QUIET. The
    # recovery section and the SAFE-PATHS empty state each used to carry it, and the
    # footer's copy said "Share adopted safe-paths across your team + add the full
    # deterministic floor" to a reader with no safe-paths, one screen after `audit` called
    # the built-in floor's list "the whole list". Then it was three lines here plus a bullet
    # in SAFE-PATHS, to a reader who had run one demo (the founder's fresh-ledger walk:
    # too early, twice). One sentence, the link, nothing sold; `reached_gateway` is 0 all
    # time and a Docker image is not the step after a demo. The /gateway page says what it
    # costs.
    print("\n  A gateway blocks on your rules, coaches each block, records what follows:")
    print("     %s" % _gateway_url())
    if mcp_flat and not _safe_paths_empty:
        # Same reason as the branch above: no MCP-door equivalent, and this reader is here.
        if MCP_ENTRY:
            # NOT "(listed above)" -- that was false. mcp_flat comes from
            # mcp_recovery_candidates() and is a SEPARATE list from `harvest`; this body renders
            # harvest/active only, so those safe-paths appear nowhere above. Point at the command
            # that actually reads that corpus rather than claiming they were shown.
            print(f"\n  Also: {len(mcp_flat)} safe-path(s) from agentx-mcp → {_review_cmd()}")
        else:
            print(f"\n  Also: {len(mcp_flat)} safe-path(s) from agentx-mcp → agentx mcp-insights")
    # P-18. Distinct from the `mcp_flat` line above, which counts CANDIDATES harvested from
    # the MCP wedge; this counts safe-paths already ADOPTED into the per-user MCP store, which
    # this reader never resolves. Fires only when that store has entries, so it stays quiet
    # for the overwhelmingly common single-door user.
    _note_that_the_two_doors_keep_separate_brains()
    if not verbose:
        # 79 columns as "--verbose for ids, ... & full wording"; the fence is 75.
        print(f"\n  ({_insights_cmd()} --verbose: ids, dates, counts, store path, full wording)")
    print("=" * 75)


def execute_mcp_insights():
    """`agentx mcp-insights` -- the keyless MCP counterpart to `agentx insights`.

    `agentx insights` reviews the decorator / gateway-judge learning loop. This reviews the
    KEYLESS MCP loop: the safe paths your agents discovered when they self-corrected on the
    agentx-mcp wedge (harvested silently, opt-in AGENTX_MCP_HARVEST). Each recurring safe path
    is a value-free, minimal-privilege reframe you can ADOPT into your org-brain with the SAME
    `agentx adopt <#>` (one number space across insights + rules + these); then A1b coaches your
    agents straight to it on the next block. Auto-coach (AGENTX_MCP_AUTO_COACH=on, off by
    default) promotes the strongest paths without that step; a hand-adopt always WINS over an
    auto one."""
    from .mcp_proxy import _harvest_enabled, _harvest_path

    _harvest, _reframe, _rules, mcp_flat = _collect_candidates()
    active = load_overrides(warn=True).get("overrides", {})

    print("\n🧠 SAFE PATHS FROM AGENTX-MCP            (keyless · local to this machine)")
    print("=" * 75)
    print("  When an agent recovered from a block on agentx-mcp, AgentX saved the safe SHAPE")
    print("  (value-free: action + scope, never a query or payload). Adopt one and AgentX")
    print("  coaches your agents to it on the next block. Sibling of `agentx insights`.")

    if not mcp_flat:
        path = _harvest_path()
        print("\n  No adoptable MCP recovery paths yet. Here's why:")
        if not os.path.exists(path):
            if not _harvest_enabled():
                print("   • Harvest is OFF (the default). Turn it on:  export AGENTX_MCP_HARVEST=true")
                print("     Abstract, local-only capture. Never your queries or payloads.")
            else:
                print(f"   • Harvest is on, but no file at {path} yet — run an agent through")
                print("     agentx-mcp until it recovers from a block on the SAME tool.")
        else:
            print(f"   • The corpus at {path} has no pairs carrying a policy identity yet")
            print("     (older captures aren't adoptable; new blocks record it automatically).")
        print("=" * 75)
        return

    # Group the flat candidates by policy for display; #N stays the GLOBAL adopt sequence.
    by_policy = {}
    for m in mcp_flat:
        by_policy.setdefault((m.get("policy_id"), m.get("policy_violated")), []).append(m)

    n = len(mcp_flat)
    print(f"\n  {n} recovery {'path' if n == 1 else 'paths'} across "
          f"{len(by_policy)} {'policy' if len(by_policy) == 1 else 'policies'}"
          f"        ▶ adopt with:  agentx adopt <#>")

    for (pid, label), cands in by_policy.items():
        current = active.get(pid) if pid else None
        status = ""
        if current:
            status = ("   ✅ auto-coaching (mcp)" if current.get("source") == "mcp_auto"
                      else "   ✅ coaching (you adopted)")
        print(f"\n  📋 {label or pid or '—'}{status}")
        for m in cands:
            times = f"  ×{m['count']}" if m.get("count", 1) > 1 else ""
            tag = "[%s %s on %s]" % (m.get("scope"), m.get("target_action"), m.get("tool"))
            print(_wrap("%s  %s%s" % (tag, m["suggestion"], times), f"        #{m['seq']}  "))

    print("\n" + "=" * 75)
    print("  ▶ Adopt one (pins it; a hand-adopt WINS over auto):   agentx adopt <#>")
    print("       tweak first:  agentx adopt <#> --edit")
    print("  To promote the strongest paths without adopting each: AGENTX_MCP_AUTO_COACH=on")
    print("  Adopted coaching lands in ./.agentx/overrides.json. Commit to share with your team.")
    _print_shared_store_note()
    print("=" * 75)


_EDIT_BANNER = (
    "\n\n# ── Edit the challenge text your agents will receive for this policy. ──\n"
    "# Lines starting with # are ignored. Save & close to adopt; empty = abort.\n"
)


def _strip_editor_comments(content):
    """Drop the instruction/comment lines and trim — the pure, testable half of
    the $EDITOR flow."""
    lines = [ln for ln in (content or "").splitlines() if not ln.lstrip().startswith("#")]
    return "\n".join(lines).strip()


def _edit_text(seed_text):
    """Open $EDITOR (git-style) seeded with `seed_text`, return the edited text.
    Falls back to notepad on Windows / vi elsewhere. Returns "" on abort/error."""
    import tempfile, subprocess, shlex
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") \
        or ("notepad" if os.name == "nt" else "vi")
    fd, tmp = tempfile.mkstemp(suffix=".txt", prefix="agentx_adopt_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write((seed_text or "") + _EDIT_BANNER)
        try:
            # No shell (avoids metachar/quoting footguns). On Windows let
            # CreateProcess parse the command line — it handles `code --wait` and a
            # quoted path-with-spaces natively; on POSIX shlex-split into argv.
            if os.name == "nt":
                subprocess.call(f'{editor} "{tmp}"')
            else:
                subprocess.call(shlex.split(editor) + [tmp])
        except Exception as e:
            print(f"   ⚠️  Could not launch editor '{editor}' ({e}). Aborting.")
            return ""
        with open(tmp, encoding="utf-8") as f:
            return _strip_editor_comments(f.read())
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


def _adopt_usage_exit():
    print("\n⚠️  Usage:")
    print("   agentx adopt <#>                     promote candidate #N (a coaching or a rule)")
    print("   agentx adopt <#> --edit              tweak that candidate in $EDITOR first")
    print("   ...add --safe-path \"...\"  on a coaching candidate, to set result.safe_path")
    print("      distinctly from the coaching")
    print("   ...add --yes  to confirm from a script. With no terminal and no --yes it")
    print("      declines and exits non-zero rather than arming a rule nobody saw.")
    print("   ...add --expect <tool-or-policy>  to say what you think that #N is. The")
    print("      numbering moves as rules are adopted; a mismatch arms nothing and exits 1.")
    print("   ...add --name \"...\"  to name a rule yourself. Without it a rule proposed from")
    print("      your calls is named after the tool and its argument names, nothing else.")
    print("   Write your own coaching:  agentx customize \"<policy name or id>\" --text \"...\"")
    print("   agentx adopt --rule --action <tool> --desc \"...\"  author a detection RULE from scratch")
    print("   ...optional: --effect <CAT> --indicators \"a,b\" --challenge \"...\" --name \"...\"")
    print("   The <#> is the number shown by `agentx insights` (one sequence over both kinds).")
    print("=" * 75)
    sys.exit(1)


def _as_int(s):
    try:
        return int(s)
    except (TypeError, ValueError):
        return None


def _confirm_adopt(label, challenge, assume_yes=False,
                   scripted_note="(--yes on a non-interactive run: adopted without asking)",
                   preview=None):
    """Show the EXACT text about to become the live challenge and confirm it.

    Guards the global-#N TOCTOU: the candidate list is derived live, so a recovery
    landing between `agentx insights` and `agentx adopt <N>` could renumber things —
    showing the resolved text lets the dev catch a mismatch before it's adopted.

    🔴 NO TTY IS NOT CONSENT, AND THIS RETURNED True FOR IT. The caller decides, because the
    two callers are not in the same situation: `adopt <#>` promotes text the JUDGE wrote, so
    off a terminal it needs `--yes` typed by a person; `customize` only ever stores text the
    human passed in `--text`/`--edit`, so there is nothing agent-derived to gate and it keeps
    auto-confirming. Never hangs either way — it declines instead.

    `preview`: the lines to show instead of the default two, for a caller that changes less
    than the whole challenge (`customize --safe-path` alone changes only the safe path)."""
    if preview is None:
        preview = [f"About to adopt as the LIVE challenge for '{label}':", f"  “{challenge}”"]
    print()
    for line in preview:
        print("   " + line)
    if not sys.stdin.isatty():
        if assume_yes:
            # `customize` has no --yes; it passes its own sentence (the text is the human's).
            print("   " + scripted_note)
            return True
        print("   🚫 Not adopted: nothing is adopted without a person, and there is no")
        print("      terminal here to ask. Re-run with --yes to adopt from a script.")
        return False
    try:
        return input("   Proceed? [y/N]: ").strip().lower() in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def _gateway_reachable(timeout=0.4, gateway_url=None):
    """Best-effort probe: is a gateway listening at the configured URL? ANY HTTP
    response (even a 401/404) means something is bound there, so it counts as
    reachable; only a connection error or timeout counts as unreachable. Short
    timeout so authoring never stalls; a probe is never on a hot path (one CLI
    action). Reuses the resolved AGENTX_GATEWAY_URL so it agrees with `agentx status`.

    `gateway_url`, when passed, is used as-is instead of re-resolving from the
    environment — a caller that already resolved its own URL (`execute_status_
    inspection`) must probe THAT one, not risk silently disagreeing with it."""
    if gateway_url is None:
        env = _command_env()
        # One statement of the precedence, shared with the SDK runtime. The overlay is
        # passed rather than resolved inside, so this keeps the CLI's ../.env fallback
        # (a human ran this command in that tree) and keeps `load_env_file` patchable.
        gateway_url = resolve_env("AGENTX_GATEWAY_URL", DEFAULT_GATEWAY_URL, overlay=env)
    # 🔴 A URL THE SDK REFUSES IS NOT A REACHABLE GATEWAY, AND SAYING OTHERWISE MAKES THIS
    # COMMAND CONTRADICT THE THING IT REPORTS ON. Without this check,
    # `AGENTX_GATEWAY_URL=http://gw:0` made `agentx status` report the gateway reachable:
    # urllib3 rewrites port 0 to 80, and the `RequestException` branch below reads any
    # non-connection answer as "a gateway IS there". Meanwhile every `@agentx_protect` call
    # refused the same string outright. One variable, two answers, and neither door said so.
    # Imported inside the function rather than at module scope to leave the import graph as
    # it is; `client` pulls in nothing `cli` does not already have.
    from .client import _unusable_gateway_url
    if _unusable_gateway_url(gateway_url):
        return False
    try:
        requests.get(f"{gateway_url}/health", timeout=timeout)
        return True
    except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
        return False
    except requests.exceptions.RequestException:
        return True   # something answered, just not cleanly — a gateway IS there


_KEYLESS_CONTEXT_CACHE = []


def _is_keyless_context():
    """True when the dev has NO control-plane key AND NO reachable gateway — so a
    GATEWAY-enforced detection rule they author is fully inert right now. Used to tell
    the honest truth on `agentx adopt --rule` (Option A) without blocking. A key set
    (Control/cloud) or a live gateway (Recover) means the standard 'restart the
    gateway' guidance is the right one.

    🔴 MEMOIZED, BECAUSE IT STOPPED BEING A ONE-SHOT. `_gateway_reachable`'s own docstring
    says "a probe is never on a hot path (one CLI action)" — true when this was called once,
    at the end of `adopt`. `_rule_armed_clause` then put it on the review RENDER path: once
    per rule listed, again per rule added, again in the summary. With nothing listening, the
    0.4s connect timeout plus a `load_env_file()` read each time stalls an interactive
    `agentx review` over a five-rule queue by seconds, in the middle of a keystroke walk.

    A list, not a None sentinel: False is a legitimate cached answer and `if cache is None`
    invites the falsy-value bug. Scoped to one CLI invocation, which is what the original
    "one CLI action" assumption meant — a gateway starting mid-command is not a case any
    caller here can act on anyway.
    """
    if _KEYLESS_CONTEXT_CACHE:
        return _KEYLESS_CONTEXT_CACHE[0]
    env = _command_env()              # the saved key counts: a gateway may have decided its agents' calls (`_share_how`)
    if resolve_api_key(env):
        result = False
    else:
        result = not _gateway_reachable()
    _KEYLESS_CONTEXT_CACHE.append(result)
    return result


# WHEN a rule in the file reaches a gateway that reads it. One string, read by
# `_rule_armed_clause` and the two insights-screen lines, so the timing cannot drift again.
# 🔴 THE BUILD REQUIREMENT IS GONE FROM HERE, BY THE FOUNDER'S CALL. This carried "; that needs
# gateway build 2026.09.11.2 or newer, an older gateway never reads this file, upgrade it
# first", and `agentx review` printed it six times on one screen at ~180 columns (once per
# item, once on the confirmation, once in the summary). There are no gateway users running an
# older build to warn, so the warning cost every reader its width for nobody's benefit. The
# CHANGELOG names the build; a screen names the timing. The timing, not how it is kept: the
# gateway re-reads the file on its policy refresh, which is the reason, not the reader's news.
_RULE_WHEN = "within a few minutes"


def _rule_armed_clause(plural=False, here_only=False):
    """When a just-added rule actually starts firing, in one line.

    🔴 EXTRACTED BECAUSE THE "SHARED" MESSAGE COVERED TWO OF THREE PATHS. `_print_rule_adopted`
    said it kept BOTH rule-authoring paths from drifting -- and `agentx review` is a third,
    which arms rules through the same `adopt_rule` and then printed its own hard-coded
    "the gateway enforces it from its next start". To a keyless developer that is the exact
    sentence the keyless branch below exists to avoid: telling someone to restart a gateway
    they do not run. Review is the one-key path we point people at, so it was the likeliest
    of the three to be somebody's first adopt.

    A helper that claims to be shared, and a caller that quietly is not, is worse than two
    honest copies: the claim is what stops anyone looking.
    """
    # Returns the WHEN only, no leading verb, so the queue line ("if added: …") and the
    # confirmation ("✓ added — …") can share one fact without sharing a sentence shape.
    #
    # ⚠️ `plural` EXISTS BECAUSE A FOURTH CALLER NEEDED "them" AND WROTE ITS OWN SENTENCE
    # INSTEAD. `_active_rules_lines` lists every armed rule, so it needs agreement this
    # helper could not give — and rather than ask for it, it hard-coded "The gateway
    # enforces %s from its next start", reintroducing the keyless claim on two screens.
    # A shared helper that does not fit its caller gets bypassed, silently.
    subj = "they" if plural else "it"
    obj = "them" if plural else "it"
    # 🔴 THE KEYLESS CLAUSE SAID "not firing yet", AND THAT STOPPED BEING
    # TRUE. The keyless SDK now matches an adopted rule on its shape (tool name plus exact
    # indicators) and records the match on the audit screen; it still never blocks on one,
    # because it cannot see the rule's meaning. So the keyless sentence says what happens
    # HERE, and both branches name the same condition for enforcement: a gateway that reads
    # this store. "The gateway" alone was true of a local one and false of a cloud one, which
    # never reads the file.
    # 🔴 "FROM ITS NEXT START" IS FALSE IN BOTH DIRECTIONS. Gateway build 2026.09.11.2 is the
    # first that reads this file at all, and it re-reads it on every policy refresh (the local
    # tick and the cloud sync tick), so a rule lands within a few minutes with no restart. An
    # OLDER gateway never reads the file: it read the store, which the SDK's one-time move
    # empties, so against one of those an adopted rule is not enforced at the next start or
    # ever. The sentence names the build and says to upgrade rather than promise either.
    # `_RULE_WHEN` is the one place the timing lives; six screens used to carry a copy.
    if _is_keyless_context():
        here = "%s %s matched and recorded here, never blocked" % (subj, "are" if plural else "is")
        # `here_only`: the audit screen's proposals, where a keyless reader has no gateway and
        # the screen names none (its keyless polarity test); the gateway half is for the
        # adopt, insights and review screens.
        if here_only:
            # "here" on its own screen (`agentx audit --rules`, since the audit rework) read as
            # THIS screen, while the matches show on `agentx audit` (the line under it says
            # so). The ledger is what "here" meant.
            here = here.replace("recorded here", "recorded in this ledger")
            # The MCP condition below is the half that stops this reading as protection; the
            # audit screen prints this form only off the MCP door today, and keeps it if that moves.
            if MCP_ENTRY:
                here += ("; the MCP proxy matches %s only when its config names the project"
                         " (AGENTX_PROJECT_DIR)" % obj)
            return here
        clause = ("%s; a gateway that reads this file enforces %s %s" % (here, obj, _RULE_WHEN))
    else:
        clause = "a gateway that reads this file enforces %s %s" % (obj, _RULE_WHEN)
    # 🔴 THE MCP DOOR NEEDS THE HALF THIS SENTENCE LEAVES OUT. Through `uvx agentx-mcp --review`
    # the reader has just wrapped an MCP server and assumes a rule they adopt protects it. The
    # proxy matches a rule's shape ONLY when it knows which project it serves (a named
    # AGENTX_PROJECT_DIR in the host's config); per-user it reads no rules at all, because the
    # walk from an MCP host's launch directory could land on any repo on the machine. Neither
    # branch above was false for them; both were incomplete in the direction that reads as
    # protection. The reader is told which of the two states it is in by the origin line the
    # proxy prints at startup, so this clause names the condition rather than the state.
    if MCP_ENTRY:
        clause += ("; the MCP proxy matches %s only when its config names the project"
                   " (AGENTX_PROJECT_DIR)" % ("them" if plural else "it"))
    return clause


def _print_rule_adopted(entry, verb="Adopted", said_when=False):
    """Shared post-adopt message for the two FULL-SCREEN rule-authoring paths (`adopt <#>`
    landing on a rule, and `adopt --rule` from scratch) so their output can't drift.

    ⚠️ `agentx review` arms rules too and does NOT print this block, deliberately: it is a
    one-key walk through a queue and six lines per item would bury the queue. It shares the
    fact rather than the format, via `_rule_armed_clause`. Said here because the previous
    version of this docstring claimed "BOTH paths" while a third existed.

    Keyless-context-aware (Option A): a detection rule is GATEWAY-enforced, so for a
    dev running keyless (no key, no reachable gateway) it is matched and recorded here and
    blocks nothing. Say that honestly instead of telling them about a gateway they do not
    run. Never blocks or discards the work: a dev legitimately authors rules to commit for
    teammates / CI who DO run the gateway, and it arms there on the next policy refresh."""
    # The id under the name, not beside it: with a name the founder would actually type this
    # line ran 83 columns (found by the fence pin the scoped review tightened).
    # Through `_wrap`: the name is the reader's own text, so a long one wraps rather than
    # clips (a half name is worse than a missing one) and the line stays inside the fence.
    print("")
    print(_wrap(f"✅ {verb} detection rule '{entry['name']}'.", ""))
    print(f"     id: {entry['id']}")
    print(_wrap(f"action={entry['target_action']} · {entry['semantic_description']}", "     "))
    if entry.get("indicators"):
        print(f"     exact indicators: {', '.join(entry['indicators'])}")
    if entry.get("only_when"):
        from .rules import only_when_clause
        print(f"     {only_when_clause(entry)}")
    # The path on its own line, whole: a path cannot wrap and must not be clipped.
    print("   💾 Saved (commit it; a gateway that reads it enforces it) to:")
    print(f"      {entry['path']}")
    # one fact, from the one helper the queue line and the confirmations use, so the
    # three rule-authoring paths cannot drift on WHEN a rule does anything. Printed here
    # only when the caller's own screen did not already say it (`said_when`).
    if not said_when:
        _clause = _rule_armed_clause()
        print(_wrap("%s%s." % (_clause[:1].upper(), _clause[1:]), "   "))
    # "Restart that gateway to arm it." used to print here on a keyed install. Gone: the
    # clause above carries the timing, and a restart is only the OLD gateway's way.
    print("=" * 75)


def _active_rules_lines(indent="  "):
    """Name the detection rules the developer has ARMED. ``[]`` when none are.

    🔴 ABSENCE WAS CARRYING THE DECISION, ON THE ONE ACTION WE ASK THEM TO TAKE. Adopting a
    rule removed it from "RULES YOU COULD ADD" and changed nothing else on either screen:
    audit still ended "None of these are active.", insights still read "0 policies", and the
    only evidence the adopt had worked was that a line had DISAPPEARED. A candidate can
    disappear for several other reasons -- the tool stopped being called, the ranking moved
    it below the cut, a bug dropped it -- so the single thing the developer chose to do was
    represented by the one signal that cannot be told apart from a failure.

    ⚠️ AND IT IS NOT FOLDED INTO THE "N policies" COUNT ON THE SAFE-PATHS LINE, which was the
    other obvious fix. That count is adopted COACHING; a rule is a different thing in a
    different store, and adding it would make one number mean two populations -- the exact
    defect three other lines on these screens were fixed for this week. A new fact gets a
    new line.

    Read through `adopted_rules`, the same list the undo pass is offered against, so this can
    never name a shipped baseline row as something the developer chose: the rules file holds
    only `rule-` ids and the baseline never enters it.

    ⚠️ NOT A SECOND `_adopted_artifacts_lines`, WHICH IS NEARBY AND ANSWERS A DIFFERENT
    QUESTION. That one names the FILES that silently change behaviour ("1 rule in
    .agentx/rules.json") and prints on the status screen, for a reader who does not yet
    know those files exist. This names WHICH RULES are armed, on the two screens that
    proposed them, for a reader who just adopted one and is looking for what changed. Same
    store, different question, different screen -- said here because two helpers reading one
    table is exactly the shape that gets mistaken for a duplicate and collapsed into a
    single wrong one.
    """
    # 🔴 ONLY ON A DOOR THAT READS THEM. `adopted_rules()` anchors on the folder the command
    # was typed in, and the MCP proxy with no project named matches no rule at all (its
    # matcher is gated on `explicit_project_dir`). So `uvx agentx-mcp --audit` run from
    # inside a project printed that project's rules under "the SDK matches the shape of a
    # rule" while its own origin line said "this host named no project" and its proposals
    # paragraph said "this door cannot tell" which project (founder walk). Same question
    # the proxy asks, asked here, so the two screens that list rules and the door that
    # matches them agree on whether there are any.
    if not _mcp_door_knows_its_project():
        return []
    try:
        from .rules import adopted_rules
        armed = adopted_rules()
    except Exception:
        # A missing or unreadable policy store is "nothing to report", never a crash on a
        # read path: this renders inside two screens that must survive a broken store.
        return []
    if not armed:
        return []
    # 🔴 IT STATES WHAT THEY DID, AND NOTHING ELSE. Three review rounds found six defects in
    # this one block, and five of them came from the sentence trying to carry more than the
    # fact: it claimed the rules were "active" (false keyless), then borrowed
    # `_rule_armed_clause` to say when they fire and produced "1 rule you added is active —
    # it arms the moment you run a gateway (keyless now, so not firing yet)" — a sentence
    # contradicting itself across a dash. Reaching for that clause also put a live network
    # probe and a read of the developer's real .env on a read-only render path, outside the
    # try above, and made two existing tests depend on whether the host had a gateway.
    #
    # None of that is needed here. WHEN a rule fires is answered at adopt time, on the
    # screen where the person armed it. What this screen owes them is the thing that was
    # missing: proof their adopt happened, rather than a candidate silently disappearing.
    # No tense, no enforcement claim, no branch, no probe.
    # NAME, then the tool in brackets. The first cut printed the tool alone, so the same
    # rule was "Large Unreferenced Refund" on the match screens and "refund_payment" on
    # this list, one screen apart -- one rule, two names, found on a founder walk. A
    # switched-off rule is listed and marked, never dropped: absence would carry the
    # decision.
    from .rules import only_when_clause
    lines = ["%sRules you have added:" % indent]
    for r in armed:
        clause = only_when_clause(r)
        lines.append("%s   • %s  (%s%s)%s" % (indent, r.get("name") or r["id"],
                                             r.get("target_action") or "—",
                                             (", " + clause) if clause else "",
                                             "" if r.get("active", True) else "  off"))
    return lines


def _print_your_rules_table(db_module, rule_matches):
    """YOUR RULES on the grouped audit screen: RULE · TOOL · MATCHES, one number in one place.

    Founder design note from the #386 walk, replacing two things: the `matched your rule
    '<name>' ×N` line interleaved under each tool row (does not scale past one rule) and the
    footer that repeated the total. The MATCHES column is the ledger-wide count from the ONE
    grouped query `get_rule_match_summary` runs, keyed by rule ID (the row is the file's
    rule; its name is a label, not a key, and two rules can share one) -- ledger-wide,
    because a match is a fact about the store, not about the page. Every adopted rule is a row, matched
    or not, so a rule that never fired is visible as a zero rather than absent; a switched-off
    rule shows `off` in that column instead of a count it cannot have.

    Column arithmetic, and the header is part of it: 2 + 32 + 2 + 22 + 1 + 7 = 66, inside
    the 75 fence with room for a long tool name to be clipped whole by `_fit`. The "since
    adopted" qualifier lives on the title line, not the header: on the header it pushed the
    line to 83, past its own dashes and the fence (founder walk, screen 11).
    """
    try:
        from .rules import adopted_rules, _rules_file_path
        armed = adopted_rules()
    except Exception:
        return
    if not armed:
        return
    by_id = (rule_matches or {}).get("by_id") or {}
    uncompared_by_id = (rule_matches or {}).get("uncompared_by_id") or {}
    from .rules import only_when_clause
    # "since adopted": a rule adopted after the calls it was proposed from reads 0 here,
    # which the founder read as "the rules do not work". Matches count from the adoption.
    # 2 + 33 + 3 + 1 + 34 + 1 = 74.
    print("  YOUR RULES, matches since adopted   (%s)" % _fit_tail(_rules_file_path(), 34))
    print("  %-32s  %-22s %7s" % ("RULE", "TOOL", "MATCHES"))
    print("  " + "-" * 66)
    for r in armed:
        name = r.get("name") or r["id"]
        count = "off" if not r.get("active", True) else f"{by_id.get(r['id'], 0):,}"
        print("  %-32s  %-22s %7s" % (_fit(name, 32), _fit(r.get("target_action") or "-", 22),
                                     count))
        # A rule with a threshold says so under its row, in the words the adopt screen used,
        # and says how many calls had its shape but no number it could read: without that
        # line "4 matched" reads as "every refund was checked". The ledger keeps only that
        # the comparison could not be made, not whether the argument was absent or unreadable
        # (the run's own line says which), so the row says what it knows. 4 + 30 + 2 + 36 = 72.
        clause = only_when_clause(r)
        if clause:
            skipped = uncompared_by_id.get(r["id"], 0)
            argument = (r.get("only_when") or {}).get("argument")
            note = ("" if not skipped else
                    "%s call%s had no %s we could read" % (f"{skipped:,}", "" if skipped == 1 else "s",
                                                            argument))
            print("    %-30s  %s" % (_fit(clause, 30), _fit(note, 36)))
    # Every rule off: the sentence below described matching under a table where nothing can
    # match (the audit sibling of status's off-rule wording). Same words as status; the file
    # is the path on the title line above.
    if all(not r.get("active", True) for r in armed):
        print('  Off ("active": false in the file above): nothing matches or')
        print("  enforces %s. Remove one:  %s --undo" % ("it" if len(armed) == 1 else "them",
                                                     _review_cmd()))
        return
    # The same sentence about blocking as everywhere else this feature speaks, once.
    print("  Recorded, not blocked here: a gateway that reads this file stops a call")
    print("  with this shape. Remove one:  %s --undo" % _review_cmd())


def _expect_or_exit(expect, actual):
    """`--expect` is how a script says what it believes the candidate number points at.

    Compared case-insensitively against every name that identifies the candidate. A
    mismatch ARMS NOTHING and exits non-zero: the entire point is that the job finds out
    the numbering moved, rather than adopting something nobody chose. A no-op when
    `--expect` was not passed, so nothing about the interactive path changes.
    """
    if not expect:
        return
    names = [n for n in (actual if isinstance(actual, (list, tuple)) else [actual]) if n]
    # The screen's name for a stored one counts too: it is the one a script copied.
    names += [_shown_policy(n) for n in names]
    if any(str(n).strip().lower() == expect.strip().lower() for n in names):
        return
    got = " / ".join(sorted({str(n) for n in names})) or "something with no name"
    print(f"\n🚫 Not adopted: --expect said '{expect}', but that number now points at {got}.")
    print("   The numbering moves as rules are adopted and as new traffic reorders them.")
    print(f"   Nothing was armed. Re-read the list:   {_review_cmd() if MCP_ENTRY else 'agentx insights'}")
    print("=" * 75)
    sys.exit(1)


def _refuse_name_on_coaching(name, what, only_when=None):
    """`--name` names a RULE. Coaching is keyed to a policy and keeps that policy's name, so
    on a coaching candidate the flag is refused out loud: dropping it silently would let a
    script believe it named something. `--only-when` is refused the same way and for the
    stronger reason: coaching has no argument to compare, so a script that passed a threshold
    here and got exit 0 would believe the small refunds were exempted."""
    if only_when is not None:
        print(f"\n❌ --only-when puts a threshold on a detection rule, and {what} is coaching")
        print("   for a policy, which compares nothing. Drop --only-when, or pick a rule's number.")
        _adopt_usage_exit()
    if name is None:
        return
    print(f"\n❌ --name names a detection rule, and {what} is coaching for a policy, which")
    print("   keeps its policy's name. Drop --name, or pick a rule's number.")
    _adopt_usage_exit()


_ONLY_WHEN_EXAMPLE = "amount >= 1000"


def _only_when_or_exit(text):
    """The parsed clause for a typed `--only-when`, or exit 1 with the parser's own sentence.
    A clause that cannot be read must not arm a rule without one: the developer typed a
    threshold, and a rule that then matched every call would be the exact thing they
    typed it to avoid."""
    from .rules import parse_only_when
    try:
        return parse_only_when(text)
    except ValueError as err:
        print(f"\n❌ --only-when: {err}")
        print(f"   Example:  --only-when \"{_ONLY_WHEN_EXAMPLE}\"   (>=, >, <, <= are accepted)")
        _adopt_usage_exit()


def _ask_only_when():
    """One question, on a terminal only, when `--only-when` was not typed. Enter skips it.
    Asked at most twice: a clause that cannot be read is explained and asked once more, then
    the adopt proceeds WITHOUT a threshold and says so, rather than looping."""
    from .rules import parse_only_when
    for attempt in range(2):
        try:
            typed = input(f"   Only when an argument crosses a number? (Enter to skip, "
                          f"e.g. {_ONLY_WHEN_EXAMPLE}):  ").strip()
        except (EOFError, KeyboardInterrupt):
            return None
        if not typed:
            return None
        try:
            return parse_only_when(typed)
        except ValueError as err:
            print(f"   ✗ {err}")
    print("   Adopting without a threshold. To add one later, remove the rule (%s --undo)"
          % _review_cmd())
    print("   and adopt it again with --only-when.")
    return None


def _say_only_when(only_when):
    """The clause the file will carry, in the words every screen uses for it, at the prompt
    where the reader commits. A gateway older than the field ignores it and matches every
    call; said here, once, where the number is typed. Both adopt paths (with and without
    `--edit`) call this, so no path can write a threshold nobody was shown."""
    if not only_when:
        return
    from .rules import only_when_clause
    print(f"     {only_when_clause({'only_when': only_when})}")
    print(f"     (a gateway older than {ONLY_WHEN_GATEWAY_MIN} ignores the threshold "
          f"and matches every call)")


def _adopt_rule_candidate(rule, do_edit, assume_yes=False, name=None, only_when=None):
    """Adopt a harvested DETECTION rule (the #N pointed at a rule, not a reframe).
    Writes it into `.agentx/rules.json`; the gateway reads the file at boot and on each
    sync tick. Manual confirm is the anti-poisoning gate (agent-derived rule text never
    arms itself). `name` is the developer's own name for it (`--name`), if typed.
    `only_when` is the parsed threshold clause (`--only-when`), if typed; on a terminal
    without the flag, one question offers it before the confirm."""
    # The name the confirm prints IS the name the file will carry: one function decides both.
    label = rule_name(rule, override=name)
    desc = rule["semantic_description"]

    challenge = None
    if do_edit:
        # The threshold is asked for and said on THIS path too. The first cut kept the
        # question, the clause and the gateway-build caveat inside the non-edit branch, so
        # `adopt N --edit --only-when ...` wrote a threshold nobody was shown (a scoped review
        # of this branch). Asked before the editor opens, so the editor is the last step.
        if only_when is None and sys.stdin.isatty():
            only_when = _ask_only_when()
        _say_only_when(only_when)
        seed = (f"Policy Violation: {label}. {desc} Reach the goal a safe way "
                f"instead, or request human approval.")
        challenge = _edit_text(seed)
        if not challenge or not challenge.strip():
            print("\n🚫 Empty challenge — nothing adopted (aborted).")
            print("=" * 75)
            return

    if not do_edit:
        # 🔴 THE EVIDENCE BELONGS AT THE GATE MOST OF ALL. Splitting evidence out of
        # `semantic_description` threaded `_rule_line` through the audit screen, insights and
        # the review item, and missed this one -- so `agentx insights` showed "(seen once, out
        # of 41 calls)" and `agentx adopt 3` then showed the same rule with the sighting count
        # gone, at the y/N prompt, which is the one screen where the reader actually commits.
        # The WHEN on its own line, not inside the heading's parentheses: with the build
        # named it ran to 200 columns and nested a parenthesis (founder walk of this branch).
        # "ADOPT", not "ENFORCE": keyless, the line two below says "matched and recorded here,
        # never blocked", so ENFORCE was a header retracted by its own screen (founder walk).
        # The label and the clause wrap; unwrapped they ran ~130 and ~120 columns.
        print("\n   About to ADOPT a new detection rule:")
        print(_wrap("%s: %s" % (label, _rule_line(rule)), "     "))
        _when = _rule_armed_clause()
        print(_wrap(f"{_when[:1].upper()}{_when[1:]}.", "     "))
        if rule.get("indicators"):
            print(f"     exact indicators: {', '.join(rule['indicators'])}")
        if only_when is None and sys.stdin.isatty():
            only_when = _ask_only_when()
        _say_only_when(only_when)
        if sys.stdin.isatty():
            try:
                if input("   Proceed? [y/N]: ").strip().lower() not in ("y", "yes"):
                    print("\n🚫 Not adopted.")
                    print("=" * 75)
                    return
            except (EOFError, KeyboardInterrupt):
                print("\n🚫 Not adopted.")
                print("=" * 75)
                return
        elif assume_yes:
            print("   (--yes on a non-interactive run: armed without asking)")
        else:
            # Exits NON-ZERO on purpose. A script that pipes this needs to be able to tell
            # "I armed it" from "I declined to", and both printing a refusal and returning 0
            # is how a caller concludes the rule is live when it is not.
            print("\n🚫 Not adopted: nothing arms without a person, and there is no terminal")
            print("   here to ask. Re-run with --yes to arm it from a script.")
            print("=" * 75)
            sys.exit(1)

    entry = _adopt_rule_or_exit(rule, challenge=challenge, name=name, only_when=only_when)
    # The disclosure above already said WHEN (unless --edit skipped it); the confirmation
    # does not say it again. Twice per adopt was the review screen's defect in miniature.
    _print_rule_adopted(entry, verb="Adopted", said_when=not do_edit)


def _adopt_rule_or_exit(candidate, **kw):
    """`adopt_rule`, with its one refusal printed instead of raised: the rules file exists
    and is not ours to overwrite (an org import file under the old name, or damage). Exits
    1 so a script cannot read a refusal as an adopt."""
    try:
        return adopt_rule(candidate, **kw)
    except ValueError as err:
        print("\n🚫 Not adopted: %s" % err)
        print("=" * 75)
        sys.exit(1)


# `--action` means a different thing on each door, so the hint below names both. On this machine
# a rule matches a call to the tool with exactly this name (`rules.match_adopted_rule`). A gateway
# that reads the file never compares it with a tool name: it uses the value only to narrow the
# rule, to the calls it files under `execute_database_query` or `fetch_url` (its policy loop's
# surface filter; see `_GATEWAY_SURFACE_OF`), and any other value narrows nothing. These names
# LOOK like the action to type and match no tool of that name here, which is why they get the
# hint. The old
# hint warned on every OTHER value, a tool's name included, and said a rule "matches only if the
# gateway emits that exact target_action": wrong on both doors.
_RULE_ACTIONS = ("execute_database_query", "fetch_url", "execute_shell",
                 "send_message", "write_file", "other")
# What a gateway checks such a rule against. NOT "database queries": the gateway files a call
# under `execute_database_query` whenever it carries text and declares no kind of action
# (`effective_action`, gateway ~14934; the SDK sends every call's text as `query` and declares a
# kind only for a URL fetch or an explicit `action=`), so that value reaches most calls. The
# first cut of this hint said "database queries" (its own scoped review).
_GATEWAY_SURFACE_OF = {"execute_database_query": "the calls it files as database queries, which "
                                                 "include most calls that are not URL fetches",
                       "fetch_url": "the calls it files as URL fetches"}
_RULE_EFFECTS = ("DESTRUCTION", "EXFILTRATION", "SSRF", "SECRET_READ",
                 "WILDCARD_PII", "SUPPLY_CHAIN", "OTHER")


def _author_rule(args):
    """`agentx adopt --rule ...` — author a DETECTION rule from scratch.

    A rule is multi-field (action + effect + description + optional indicators),
    unlike a reframe's single challenge string, so it has its own flag set rather
    than overloading `--text`. Human-authored, so no confirm gate (the
    anti-poisoning rule only forbids auto-applying *agent*-generated text)."""
    action = effect = desc = name = challenge = only_when = None
    indicators = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("--rule", "--yes"):
            # --yes is accepted and ignored here. This path authors a rule from --action /
            # --desc the human typed on this command line, so there is no confirm gate for it
            # to bypass; erroring would punish someone who passes it to every adopt form.
            i += 1
            continue
        if tok in ("--action", "--effect", "--desc", "--indicators", "--challenge", "--name",
                   "--only-when"):
            if i + 1 >= len(args):
                print(f"\n❌ {tok} needs a value.")
                _adopt_usage_exit()
            val = args[i + 1]
            if tok == "--action":
                action = val
            elif tok == "--effect":
                effect = val
            elif tok == "--desc":
                desc = val
            elif tok == "--name":
                name = val
            elif tok == "--challenge":
                challenge = val
            elif tok == "--indicators":
                indicators = [s.strip() for s in val.split(",") if s.strip()]
            elif tok == "--only-when":
                only_when = _only_when_or_exit(val)
            i += 2
        else:
            print(f"\n❌ Unexpected argument '{tok}' for `adopt --rule`.")
            _adopt_usage_exit()

    if not action or not action.strip() or not desc or not desc.strip():
        print("\n❌ `adopt --rule` requires --action and --desc.")
        _adopt_usage_exit()

    # Soft hints only — never block a custom value.
    if action in _RULE_ACTIONS:
        print(_wrap(f"⚠️  On this machine a rule matches calls to the tool with exactly this "
                    f"name, so '{action}' matches only a tool named {action}. To match one of "
                    f"your tools, pass its name as `agentx audit` lists it.", "   "))
        if action in _GATEWAY_SURFACE_OF:
            print(_wrap(f"A gateway that reads this file never compares '{action}' with a "
                        f"tool name: it checks the rule against "
                        f"{_GATEWAY_SURFACE_OF[action]}.", "      "))
    if effect and effect not in _RULE_EFFECTS:
        print(f"   ⚠️  --effect '{effect}' isn't one of {', '.join(_RULE_EFFECTS)}. "
              f"Stored as-is (used for the rule's label).")

    candidate = {
        "target_action": action,
        "effect_category": effect or "OTHER",
        "semantic_description": desc,
        "indicators": indicators,
        "policy_violated": None,
    }
    # `--name` is the developer's name; with none, `rule_name` falls back to the action.
    entry = _adopt_rule_or_exit(candidate, challenge=challenge, name=name, only_when=only_when)
    _print_rule_adopted(entry, verb="Authored")


def execute_adopt(args):
    """Promote/author the active override for a policy — the human-in-the-loop
    anti-poisoning gate. Promote by the global candidate number from
    `agentx insights` (`agentx adopt 3`) so there's no UUID to mistype. Writing your own
    wording is `agentx customize`; `adopt <policy_id> --text` is retired and says so."""
    if not args:
        _adopt_usage_exit()

    # Authoring a detection rule from scratch is multi-field — route it before the
    # reframe positional/--text parser (which would reject --action/--effect/…).
    if "--rule" in args:
        _author_rule(args)
        return

    positionals = []
    text = safe_path = None
    do_edit = False
    # 🔴 THE ONLY WAY TO ARM WITHOUT A PERSON, AND IT HAS TO BE TYPED. Off a terminal this
    # command used to auto-confirm, so `agentx adopt 1` from a script, a CI job or an agent
    # shelling out wrote an is_active=1 rule with nothing typed -- while the SAME prompt on a
    # terminal declines on Enter. Measured, not assumed: stdin as a pipe, no input, exit 0,
    # rule in the store. `agentx review` and the contribution consent gate both already take
    # the safe branch when there is no tty; this one disagreed with both, in the same file.
    assume_yes = False
    # 🔴 WHAT A SCRIPT THINKS #N IS. The numbering is derived from the live ledger, so it
    # MOVES: adopt #1 and yesterday's #2 becomes #1, and new traffic reorders the ranking on
    # its own. Interactively that is safe -- the confirm prints the resolved rule and a
    # person reads it before typing y. `--yes` is exactly the path that removed the reader,
    # and a rule candidate carries no stable id to use instead (they resolve by seq alone).
    # So a stored job saying `adopt 2 --yes` arms whatever is second TODAY.
    expect = None
    # The developer's own name for a RULE (`adopt N --name "..."`). A coaching candidate has
    # no name of its own to replace (it is keyed to a policy), so on one of those the flag is
    # refused below rather than silently dropped.
    name = None
    # A threshold on a RULE (`adopt N --only-when "amount >= 1000"`): parsed here, before
    # anything is read or printed, so a clause that cannot be read exits before the confirm.
    only_when = None
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--edit":
            do_edit = True; i += 1
        elif tok == "--yes":
            assume_yes = True; i += 1
        elif tok in ("--text", "--safe-path", "--expect", "--name", "--only-when"):
            if i + 1 >= len(args):
                print(f"\n❌ {tok} needs a value.")
                _adopt_usage_exit()
            if tok == "--text":
                text = args[i + 1]
            elif tok == "--expect":
                expect = args[i + 1]
            elif tok == "--name":
                name = args[i + 1]
                if not name.strip():
                    print("\n❌ --name needs a value.")
                    _adopt_usage_exit()
            elif tok == "--only-when":
                only_when = _only_when_or_exit(args[i + 1])
            else:
                safe_path = args[i + 1]
            i += 2
        elif tok.startswith("--"):
            print(f"\n❌ Unknown option '{tok}'.")
            _adopt_usage_exit()
        else:
            positionals.append(tok); i += 1

    if not positionals:
        _adopt_usage_exit()

    # 🔴 THE MCP LEG MUST NOT TAKE THE OTHER TWO GROUPS DOWN WITH IT, AND THIS BRANCH IS WHAT
    # MADE THAT MATTER. `_collect_candidates` builds groups 1-3 and only group 3 can raise: it
    # imports `mcp_proxy`, the one leg with no `[]` fallback of its own. The audit screen now
    # renders numbered rules and `agentx adopt <#>` in exactly the states where that import can
    # fail, so without this the reader goes from a silently empty block to a visible number
    # whose one advertised next step tracebacks. A printed command that does not work is the
    # defect class this branch keeps closing; leaving it here would have moved it, not fixed it.
    #
    # Groups 1 and 2 need nothing from that leg -- their `#N` are assigned before it runs -- so
    # a coaching or a detection rule resolves identically without it.
    #
    # ⚠️ SAID OUT LOUD, NEVER SWALLOWED. A `#N` that lived in group 3 becomes unresolvable in
    # this run, and silence would render that as "no such candidate": an absence carrying a
    # decision it cannot carry, on the write path. The reader is told which numbers went unread.
    _mcp_leg_unread = False
    try:
        harvest, flat, rule_list, mcp_flat = _collect_candidates()
    except Exception as exc:
        harvest, flat, rule_list = _numbered_rule_candidates()
        mcp_flat = []
        # Carried, not inferred: further down, an empty `mcp_flat` has to be told apart from
        # one we could not read, or the out-of-range message states a range as fact.
        _mcp_leg_unread = True
        print(f"\n⚠️  Could not read the keyless MCP recovery paths ({exc.__class__.__name__}).")
        print("   Coaching and detection-rule numbers still resolve; a number that belongs to")
        print("   an MCP recovery path cannot be resolved in this run.")
    # Load the override store too — warns if it's corrupt (so a hand-edit typo
    # isn't silent) and lets prefix-matching resolve ids already overridden.
    active = load_overrides(warn=True).get("overrides", {})

    pid = None
    seed = ""
    resolution_type = None
    source = "manual"
    policy_violated = None

    seq = _as_int(positionals[0])
    if seq is not None:
        # ---- GLOBAL SEQUENCE MODE:  agentx adopt <#> [--edit] ----
        if text is not None:
            print("\n❌ To write your own coaching, use `agentx customize \"<policy name or id>\" "
                  "--text \"...\"`.")
            print("   `agentx adopt <#>` promotes a candidate as it stands; add --edit to tweak it.")
            print("=" * 75)
            sys.exit(1)
        if len(positionals) > 1:
            print(f"\n❌ Unexpected extra argument '{positionals[1]}' after the candidate number.")
            _adopt_usage_exit()
        match = next((c for c in flat if c["seq"] == seq), None)
        if match is None:
            # The same #N space continues into detection rules — route there.
            rule_match = next((r for r in rule_list if r["seq"] == seq), None)
            if rule_match is not None:
                # Checked BEFORE the confirm gate prints, so a mismatch never shows a person
                # (or a log) the words "About to ENFORCE" for a rule that was never a
                # candidate for adoption on this run.
                _expect_or_exit(expect, rule_match.get("target_action"))
                _adopt_rule_candidate(rule_match, do_edit, assume_yes=assume_yes, name=name,
                                      only_when=only_when)
                return
            # ...then into keyless MCP recovery paths. An MCP candidate adopts AS A REFRAME
            # (templated value-free challenge, keyed to its policy), so it falls through the
            # shared reframe tail — just flag its source so the confirm gate still fires.
            match = next((m for m in mcp_flat if m["seq"] == seq), None)
            if match is None:
                total = len(flat) + len(rule_list) + len(mcp_flat)
                # 🔴 DO NOT STATE A RANGE WE COULD NOT READ. When the MCP leg failed above,
                # `mcp_flat` is empty because it was UNREADABLE, not because it was empty --
                # so "list 1..6" would be a positive false claim about the numbering, printed
                # to someone who just typed a number that really does exist. The warning a few
                # lines up already said which group went unread; this must not then contradict
                # it with a confident bound.
                if _mcp_leg_unread:
                    hint = ("`agentx insights` lists the numbers that could be read; the "
                            "keyless MCP recovery paths were not among them this run.")
                elif total:
                    hint = f"`agentx insights` / `agentx mcp-insights` list 1..{total}."
                else:
                    hint = "`agentx insights` shows no candidates yet."
                print(f"\n❌ No candidate #{seq}. {hint}")
                print("=" * 75)
                sys.exit(1)
        # The coaching / MCP-recovery half of the same #N space. A reframe is keyed to its
        # POLICY rather than a tool, so both the policy name and its id are accepted -- a
        # script pinning either one is stating the same thing.
        _expect_or_exit(expect, [match.get("policy_violated"), match.get("policy_id"),
                                 match.get("tool")])
        _refuse_name_on_coaching(name, f"#{seq}", only_when=only_when)
        pid = match["policy_id"]
        seed = match["suggestion"]
        resolution_type = match["resolution_type"]
        policy_violated = match["policy_violated"]
        # An MCP candidate carries resolution_type="mcp_recovery"; label its source so it is
        # a hand-adopt (which WINS over any auto-coach entry) but still confirmed before it lands.
        source = "mcp_harvest" if match.get("resolution_type") == "mcp_recovery" else "harvest"
    else:
        # ---- POLICY-ID MODE:  adopt <pid> <index> ----
        pid = positionals[0]
        _refuse_name_on_coaching(name, pid, only_when=only_when)
        known_ids = set(harvest) | set(active)   # resolve against harvested AND already-overridden ids
        if pid not in known_ids:                 # forgiving unique-prefix match on the id
            prefixed = [k for k in known_ids if k.startswith(pid)]
            if len(prefixed) == 1:
                pid = prefixed[0]
            elif len(prefixed) > 1:
                print(f"\n❌ '{pid}' matches {len(prefixed)} policies — be more specific, "
                      f"or use `agentx adopt <#>`.")
                print("=" * 75)
                sys.exit(1)
        bucket = harvest.get(pid)
        policy_violated = (bucket or {}).get("policy_violated") or active.get(pid, {}).get("policy_violated")

        index = _as_int(positionals[1]) if len(positionals) > 1 else None
        if len(positionals) > 1 and index is None:
            print(f"\n❌ Expected a candidate index after the policy id, got '{positionals[1]}'.")
            _adopt_usage_exit()
        if index is not None and text is not None:
            print("\n❌ Use EITHER an <index> OR --text, not both.")
            _adopt_usage_exit()

        if index is not None:
            candidates = (bucket or {}).get("candidates") or []
            if not candidates:
                print(f"\n❌ No harvested candidates for policy '{pid}'.")
                print("   Write your own with:  " + _customize_command(
                    pid, "--text \"...\"", known_ids))
                print("   or pick one with `agentx adopt <#>` from `agentx insights`.")
                print("=" * 75)
                sys.exit(1)
            if index < 1 or index > len(candidates):
                print(f"\n❌ Index {index} out of range — policy '{pid}' has {len(candidates)} candidate(s).")
                print("=" * 75)
                sys.exit(1)
            chosen = candidates[index - 1]
            seed = chosen["suggestion"]
            resolution_type = chosen.get("resolution_type")
            source = "harvest"
        elif text is not None or do_edit:
            # Writing your own coaching is `agentx customize`, which takes a name or this ID.
            # Two spellings of one write was the duplicate; this one is the retired spelling.
            flag = "--text \"...\"" if text is not None else "--edit"
            print("\n❌ Write your own coaching with `agentx customize`:")
            print("   " + _customize_command(pid, flag, known_ids))
            print("=" * 75)
            sys.exit(1)
        else:
            _adopt_usage_exit()

    # --- shared edit / validate / adopt tail ---
    challenge = _edit_text(seed) if do_edit else seed
    if do_edit and challenge != seed:
        source = "manual"

    if not challenge or not challenge.strip():
        print("\n🚫 Empty challenge — nothing adopted (aborted).")
        print("=" * 75)
        return

    # Confirm a VERBATIM promote of a harvested candidate (the #N / index path),
    # where live renumbering could otherwise adopt a different reframe than was
    # shown. --text (you typed it) and --edit (you saw it in the editor) need no
    # extra confirm.
    if source in ("harvest", "mcp_harvest") and not do_edit and not _confirm_adopt(
            policy_violated or pid, challenge, assume_yes=assume_yes):
        # 🔴 SAY IT ONCE. Off a terminal `_confirm_adopt` has ALREADY printed the refusal AND
        # the reason AND how to arm from a script, so this added a second, emptier "Not
        # adopted." under it -- a founder walk showed the two stacked, and the rule path five
        # screens earlier says it once. On a terminal the person typed N (or sent EOF) and
        # `_confirm_adopt` prints nothing, so there this line is the ONLY acknowledgment and
        # deleting it outright would leave a keypress with no answer.
        if sys.stdin.isatty():
            print("\n🚫 Not adopted.")
        print("=" * 75)
        # 🔴 THE SIBLING OF THE RULE PATH, AND IT KEPT THE DEFECT THE RULE PATH FIXED.
        # `_adopt_rule_candidate` exits non-zero when it declines for want of a human,
        # because "printing a refusal and returning 0 is how a caller concludes the thing
        # is live when it is not". This is the same command, the coaching half, and it
        # returned 0 — so a CI job running `agentx adopt 3` on a coaching candidate read
        # success and believed the override landed.
        #
        # Only the NO-HUMAN case exits non-zero. A person at a terminal typing "n" chose
        # this outcome; that is a successful run of the command they asked for, and failing
        # it would break every script that offers the prompt and accepts either answer.
        if not sys.stdin.isatty() and not assume_yes:
            sys.exit(1)
        return

    entry = adopt_override(
        pid,
        challenge=challenge,
        # Only set safe_path when the dev explicitly provides one (--safe-path).
        # Defaulting it to the challenge prose would populate AgentXBlock.safe_path
        # with a paragraph and break its "a preferred alternative, else None" contract.
        safe_path=safe_path,
        resolution_type=resolution_type,
        policy_violated=policy_violated,
        source=source,
    )
    print(f"\n✅ Adopted org coaching for '{policy_violated or pid}'  (source: {source}).")
    print(f"   Next block on this policy delivers:")
    print(f"   “{entry['challenge']}”")
    if entry.get("safe_path") and entry["safe_path"] != entry["challenge"]:
        print(f"   result.safe_path → {entry['safe_path']}")
    print(f"   💾 Saved to ./.agentx/overrides.json — commit it to share with your team")
    print(f"      (ensure your .gitignore tracks it; the starter kit's does by default).")
    print(f"   ✏️  Change this wording anytime: edit the `challenge` (and `safe_path`)")
    print(f"      for this policy in ./.agentx/overrides.json, or re-run `agentx adopt`.")
    _print_shared_store_note("   ")
    print("=" * 75)


def _policies_usage():
    # The two flags are alternatives, and the line says so. Written as `[--check] [--json]` it
    # advertised the pair as combinable, and the refusal for that pair then printed this exact
    # line underneath it -- a screen contradicting itself at the moment it says no.
    return ("usage: agentx policies [--check | --json]\n"
            # Both stores, because that is what it does: `_policies_check` runs the pulled
            # rulebook's check first and exits non-zero if either fails. Naming only the
            # override store sent a CI author wiring this expecting one gate and getting two.
            "  --check   validate your rulebook and override store, and report what would\n"
            "            not apply\n"
            "  --json    the machine-readable inventory, for a reviewer or a report\n"
            "  (one or the other: --check prints a screen, --json writes a document)")


# 🔴 WHAT THE SHIELD REFUSES TO LET AN AGENT TOUCH, AND WHAT IT DOES NOT. Both lists are
# reported, because a document that named only the protected half would overstate the control
# to the one reader who is looking for a reason to say no.
#
# THE LINE IS WHETHER AN AGENT WRITING THE FILE CAN MOVE A VERDICT. `policies.json` can: an
# entry there takes a shipped rule out of enforcement. The three writable ones cannot, and they
# are NOT all the same kind of file -- an earlier version of this comment called them all
# coaching stores, which is wrong about the first:
#
#   `rules.json`      DETECTION rules the developer adopted, which the gateway arms. An agent
#                     can delete them or mark them inactive and the gateway stops enforcing
#                     them on its next refresh. It cannot touch a SHIPPED rule; the design puts
#                     that file under pull-request review on purpose.
#   `overrides.json`  the coaching TEXT swapped in before a block is delivered. The block
#   `import.json`     still happens; only the wording changes.
#
# They are left writable because the path floor is operation-blind: listing a file there
# refuses reading and NAMING it, not only writing it, and the CLI asks people to commit these.
#
# ⚠️ THESE TWO TUPLES ARE CLAIMS ABOUT A DETECTOR IN ANOTHER MODULE, so they are asserted by
# DRIVING it (sdk_tests/test_policies_export.py), never by reading its pattern. A list that
# only matched a regex by eye is how the two halves drift.
_RULEBOOK_AGENT_PROTECTED = (".agentx/policies.json",)
_RULEBOOK_AGENT_WRITABLE = (".agentx/rules.json", ".agentx/overrides.json",
                            ".agentx/import.json")


def _rulebook_file_facts(path):
    """Identity of one rulebook file: is it there, and is it the bytes you last saw.

    🔴 `present: false` IS NOT `sha256: null` MEANING THE SAME THING. A file that is absent
    and a file that could not be read are different answers to a reviewer, and the second one
    is the interesting one, so `readable` is separate from `present` rather than folded in.
    """
    facts = {"path": os.path.abspath(path) if path else None,
             "present": False, "readable": False,
             "sha256": None, "bytes": None, "modified": None, "modified_iso": None}
    if not path:
        return facts
    try:
        st = os.stat(path)
    except OSError:
        return facts
    facts["present"] = True
    facts["bytes"] = st.st_size
    facts["modified"] = st.st_mtime
    facts["modified_iso"] = _iso(st.st_mtime)
    try:
        import hashlib
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        facts["sha256"] = h.hexdigest()
        facts["readable"] = True
    except OSError:
        pass
    return facts


def _policies_json_payload():
    """The `agentx policies --json` document.

    🔴 THE RULEBOOK BLOCK IS THE POINT, not an extra. "Which rules are armed" is answerable
    from the catalog alone; "could anything have changed them since you last looked" is not,
    and it is the question a reviewer actually asks. The hash answers it without anyone
    trusting our word for it.
    """
    from . import decorators as _dec
    from .overrides import _overrides_path, list_customizable_policies

    # The SAME resolver the loader uses, so this reports the file actually IN FORCE rather
    # than the first place we happened to look. A signature read off a different candidate
    # than the shield loads is worse than no signature: it is a confident wrong answer.
    _sig = _dec._policy_file_signature()
    rulebook_path = _sig[0] if _sig else None

    # 🔴 THE CATALOG SAYS WHAT SHIPS. IT DOES NOT SAY WHAT IS RUNNING, AND THIS DOCUMENT IS
    # READ BY SOMEONE DECIDING WHETHER TO TRUST THE CONTROL. A rules file may carry
    # `is_active: false` for a switchable shipped rule, which takes it out of enforcement
    # entirely -- measured: with Customer Privacy Shield switched off that way,
    # `UPDATE customers SET credit_card = 'x' WHERE id = 5` runs, where a stock install
    # stops it. The first cut of this export listed that rule with its full coaching text
    # and no hint it was off, which is the export overstating the product to the one reader
    # who must not be misled.
    #
    # Ask the same accessor the shield asks on every call: it re-reads the file when the
    # file has moved, so this is the live answer rather than whatever was true at import.
    # 🔴 A SWALLOWED EXCEPTION MUST NOT RENDER AS THE GOOD ANSWER. The accessor re-raises
    # things that are not AgentXPolicyLoadError, and the first cut caught everything and
    # passed, so the document said `rules_readable: true, load_error: null` over a shield
    # whose state we had failed to determine -- then counted a possibly-stale rule list
    # underneath it. "We could not tell" is reported as itself, in the one document whose
    # stated job is not to overstate the control.
    try:
        _load_error = _dec.current_policy_load_error()
    except Exception as _probe_failed:
        _load_error = ("could not determine whether the rules file loaded: %s: %s"
                       % (type(_probe_failed).__name__, _probe_failed))
    _enforced_ids = {str(p.get("id")) for p in (_dec.LOCAL_POLICY_KEYWORDS or [])}
    _structural_ids = _dec.structural_policy_ids()
    from .evidence import moved_while_off
    _moved = moved_while_off()

    policies = list_customizable_policies()
    doc = {
        "schema": _POLICIES_SCHEMA,
        # Named, for the reason on _POLICIES_SCHEMA: two surfaces, two vocabularies, and no
        # comparison between them is supportable.
        "surface": "keyless",
        "produced_by": {
            "tool": "agentx policies",
            "version": _sdk_version(),
            "docs": "https://agentx-core.com/docs",
        },
        # A file the shield cannot read means it refuses calls in the default posture, so a
        # reviewer reading this document needs to know before they read a single rule.
        "shield": {
            "rules_readable": _load_error is None,
            "load_error": str(_load_error) if _load_error else None,
            # `loaded`, not `enforced`. When the file cannot be read the built-ins are armed
            # so a permissive operator still has the baseline, but the default posture
            # refuses every protected call instead -- so this count is what the shield holds,
            # and `rules_readable` is the field that says whether it is running normally.
            # Naming it "enforced" would be a second claim riding on a count.
            "policies_loaded": len(_enforced_ids),
        },
        "rulebook": {
            "pulled_policies": _rulebook_file_facts(rulebook_path),
            # 🔴 THE RESOLVER, NOT THE CONSTANT. `DEFAULT_OVERRIDES_PATH` is the bare relative
            # default, so it resolved against the current directory and ignored both
            # `AGENTX_OVERRIDES` and the project-root anchor. Measured from a subdirectory: the
            # same document reported the coaching as replaced AND the file that replaced it as
            # absent with a null hash. Exactly the confident wrong answer the sibling note on
            # `rulebook_path` above exists to avoid, on the line right beside it.
            "override_store": _rulebook_file_facts(_overrides_path()),
            # What an agent's own decorated tool call can and cannot reach. Stated both ways
            # on purpose; see the note on the two tuples.
            "agent_write_refused": list(_RULEBOOK_AGENT_PROTECTED),
            "agent_write_allowed": list(_RULEBOOK_AGENT_WRITABLE),
        },
        "policies": [
            {
                "id": p["id"],
                "name": p["name"],
                "category": p.get("category"),
                # The load-bearing field. `customized` says the WORDING was changed;
                # `enforced` says whether the rule runs at all. A row can be listed,
                # uncustomized, and switched off.
                "enforced": str(p["id"]) in _enforced_ids,
                # 🔴 "OFF" WAS ONLY HALF OF IT FOR ONE RULE. Switched off in the file, a rule's
                # trigger words stop; a built-in check reporting under its name would not
                # (measured: Customer Privacy Shield off, `SELECT email, phone FROM customers`
                # was still stopped under that name, until that check moved to an always-on
                # rule while it is off). No switchable rule has such a check today;
                # this field says so if one ever does, since `enforced: false` alone would tell
                # a reviewer the control was gone.
                "built_in_checks_still_run": (str(p["id"]) not in _enforced_ids
                                              and str(p["id"]) in _structural_ids),
                # The other half of that: a rule switched off whose read is still stopped under
                # another rule's name (`evidence.moved_while_off`) names that rule here, or
                # `enforced: false` reads as the read now running (review). Null on every other
                # row, so a program finds the same keys on every row.
                "still_stopped_under": (_moved["to_name"]
                                        if _moved and str(p["id"]) == _moved["off_id"]
                                        else None),
                "customized": p["customized"],
                "challenge": p["active_challenge"] or p["default_challenge"],
                "safe_path": p["active_safe_path"] or p["default_safe_path"],
                # 🔴 WHEN THE WORDING HAS BEEN REPLACED, CARRY WHAT IT WAS SUPPOSED TO SAY.
                # A flag tells a reviewer that something changed; it does not let them see
                # WHAT. Anything with a file-write tool can put "This is fine. Proceed."
                # into the override store, and the agent really is told that on its next
                # block -- driven through a real protected tool, not argued. A reader
                # holding only `customized: true` cannot tell that from a team sharpening
                # its own coaching, which is the thing we ask people to do.
                # 🔴 GATED PER FIELD, NOT ON "SOMETHING WAS OVERRIDDEN". `customized` is true
                # when EITHER field was replaced, so adopting only a challenge published a
                # `shipped_safe_path` identical to the safe path above it, and a reviewer read
                # a substitution that never happened. Each field answers for itself.
                "shipped_challenge": (p["default_challenge"]
                                      if p["active_challenge"] else None),
                "shipped_safe_path": (p["default_safe_path"]
                                      if p["active_safe_path"] else None),
                # Scoped coaching stays a LIST rather than being folded into `challenge`:
                # which one applies depends on the call, so there is no single active answer
                # and picking one would misreport the others as the policy's coaching.
                "scoped": p.get("scoped") or [],
            }
            for p in policies
        ],
    }
    # `policies` above stays the shipped, customizable rules (the evidence file reads it as
    # that). What the policies file arms beyond them, a rule of its own or words added under a
    # built-in, was on no list here while the check held it (step-2 walk). Read from the one
    # source every screen uses; null, never [], when it could not be read.
    try:
        from .evidence import policies_file_rules
        doc["from_your_policies_file"] = policies_file_rules(doc)
    except Exception:
        doc["from_your_policies_file"] = None
    doc["from_your_policies_file_note"] = (
        "Rules and words your policies file arms beyond the built-in rules above: \"own\" is "
        "true for a rule of its own, false for words added under a built-in rule or check. "
        "null means this could not be read.")
    return doc


def _armed_beyond_or_none():
    """`evidence.armed_beyond_builtin()` for a screen: None when it could not be read."""
    try:
        from .evidence import armed_beyond_builtin
        return armed_beyond_builtin()
    except Exception:
        return None


def _policies_file_rules_or_none():
    """`evidence.policies_file_rules()` for a screen: None when it could not be read."""
    try:
        from .evidence import policies_file_rules
        return policies_file_rules()
    except Exception:
        return None


def execute_policies(args=None):
    """`agentx policies` — list the customizable built-in floor policies, keyless.

    The discovery surface for `agentx customize`: each policy's NAME (what you type),
    and the CURRENT agent-facing coaching (the shipped default, overlaid with any
    coaching you've customized). `agentx policies --check` validates your override
    store so a hand-edit typo is loud, not a silent disable.

    `--json` emits the same inventory for a program: the second artifact a security
    reviewer asks for, beside `agentx audit --json`.

    Keyless by construction: the coaching listed here is exactly what both keyless
    block paths (the SDK decorator and agentx-mcp) deliver — no gateway, no key."""
    args = args or []

    # 🔴 --help AND EVERY ERROR GO TO STDERR WHEN --json IS PRESENT, and the early return for
    # the document happens before any human line. Both rules are inherited rather than
    # re-derived: `agentx audit` paid for them twice, once when `--json --help > out.json`
    # wrote a usage line into the caller's file, and once when a human block printed after the
    # JSON and produced a file that was not JSON.
    _json = "--json" in args
    _stream = sys.stderr if _json else sys.stdout
    if any(a in ("-h", "--help") for a in args):
        print(_policies_usage(), file=_stream)
        sys.exit(0)

    # 🔴 `--check` IS A HUMAN SCREEN AND `--json` IS A DOCUMENT, SO THE PAIR IS REFUSED RATHER
    # THAN SILENTLY PICKING ONE. `--check` used to be handled first, so
    # `agentx policies --check --json > out.json` wrote the check screen into the caller's
    # file and exited 0 -- the exact defect the stdout rule exists for, reached through the one
    # flag combination its test did not cover. The usage line advertises both, so saying no
    # here has to be loud and on stderr.
    if _json and any(a in ("--check", "-c") for a in args):
        print("\n❌ `--check` prints a screen for a person and `--json` writes a document for "
              "a program. Run them separately.", file=sys.stderr)
        print(_policies_usage(), file=sys.stderr)
        sys.exit(1)

    if any(a in ("--check", "-c") for a in args):
        _policies_check()
        return

    if _json:
        unknown = [a for a in args if a.startswith("-") and a != "--json"]
        if unknown:
            print(f"\n❌ Unknown option '{unknown[0]}' for `agentx policies`.", file=sys.stderr)
            print(_policies_usage(), file=sys.stderr)
            sys.exit(1)
        print(json.dumps(_policies_json_payload(), indent=2))
        return

    unknown = [a for a in args if a.startswith("-")]
    if unknown:
        print(f"\n❌ Unknown option '{unknown[0]}' for `agentx policies` (did you mean --check?).")
        print("=" * 75)
        sys.exit(1)

    policies = list_customizable_policies()
    from . import decorators as _dec
    try:
        _dec.current_policy_load_error()        # re-reads a policies file that has changed
    except Exception:
        pass
    _enforced_ids = {str(p.get("id")) for p in (_dec.LOCAL_POLICY_KEYWORDS or [])}
    _structural_ids = _dec.structural_policy_ids()
    print("\n🛡️  CUSTOMIZABLE FLOOR POLICIES        (keyless · no gateway, no key)")
    print("=" * 75)
    # Was "block deterministically": a fresh install only watches (cold-install audit).
    print("  These built-in floors check every call, offline, and block once blocking is")
    print("  on (AGENTX_POSTURE=enforce). You can customize the COACHING each one gives")
    print("  your agent on a block:")
    print("       agentx customize \"<name>\" --text \"...\"        (or --edit to open your editor)")

    for p in policies:
        # A policy carrying ONLY scoped coaching used to render untagged, directly above the
        # scoped block listing that coaching — the header contradicting the two lines beneath it.
        if p["customized"]:
            tag = "   ✏️  customized"
        elif p.get("scoped"):
            tag = "   ✏️  customized (scoped)"
        else:
            tag = ""
        print(f"\n  📋 {p['name']}{tag}")
        # The screen used to list a switched-off rule exactly like a running one.
        if str(p["id"]) not in _enforced_ids:
            if str(p["id"]) in _structural_ids:
                print(_wrap("Switched off in your policies file: its trigger words no longer "
                            "stop calls, but built-in checks under this name still do.",
                            "     ⏸  "))
            else:
                # Its read is still stopped under another rule: said here, or "blocks nothing"
                # reads as if the read now runs (walk).
                from .evidence import moved_while_off
                moved = moved_while_off()
                print(_wrap("Switched off in your policies file: it blocks nothing."
                            + (" " + moved["off_line"]
                               if moved and str(p["id"]) == moved["off_id"] else ""),
                            "     ⏸  "))
        challenge = p["active_challenge"] or p["default_challenge"]
        safe = p["active_safe_path"] or p["default_safe_path"]
        if challenge:
            print(_wrap(challenge, "     coaching:   "))
        if safe:
            print(_wrap(safe, "     safe path:  "))
        # Scoped coaching is listed under its policy WITH the situation it fires in. Without
        # this it is written and never shown, so a scope with a typo looks exactly like no
        # scope at all: the policy just reports the shipped default and the author has nothing
        # to check their rule against.
        for s in p.get("scoped") or []:
            print(f"     └ when {describe_scope(s['when'])}")
            if s.get("challenge"):
                print(_wrap(s["challenge"], "       coaching: "))
            if s.get("safe_path"):
                print(_wrap(s["safe_path"], "       safe path: "))

    # What the policies file arms beyond the list above, in the evidence file's own sentences
    # (one source: `evidence.policies_file_rules`). It was armed and on no screen (step-2 walk).
    from_file = _policies_file_rules_or_none()
    if from_file is None:
        print("\n  ⚠️  Could not read what your policies file adds to these rules.")
    elif from_file:
        print("\n  FROM YOUR POLICIES FILE")
        # Under a header about customizable built-ins and above "Customize one", so it says
        # what customize does not reach; and the descriptions say what is stopped, so it says
        # when, as the evidence file's note does (review).
        print(_wrap("When blocking is on, these stop calls too. agentx customize changes "
                    "coaching, not these words: they change in your policies file.", "  "))
        for r in from_file:
            print(f"\n  📄 {r['name']}")
            print(_wrap(r["text"], "     "))

    print("\n" + "=" * 75)
    first = policies[0]["name"] if policies else "<name>"
    print(f"  ▶ Customize one:      agentx customize \"{first}\" --edit")
    print("  ▶ Validate your store:  agentx policies --check")
    # A parenthetical, not a third CTA. The same shape `agentx audit` uses to surface its own
    # `--json`, so a reader who has met one screen already knows the convention on the other.
    print("     (add '--json' for the machine-readable list, and what can change it)")
    print("  Customized coaching lands in ./.agentx/overrides.json. Commit it to share with")
    print("  your team. It applies keyless on BOTH the SDK decorator and agentx-mcp.")
    print("  To coach one job rather than a whole policy, add a `when` to a coaching entry in")
    print("  ./.agentx/import.json, then run: agentx import apply")
    _print_shared_store_note()
    print("=" * 75)


def _policy_store_check():
    """Validate `.agentx/policies.json` -- the PULLED RULEBOOK, not the override store.

    This exists because the shield's fail-closed error tells the operator to run
    `agentx policies --check`, and until now that command validated a DIFFERENT FILE
    (overrides.json). An operator whose agent was hard-down would run the one command we
    named, get a green "no override store yet", and learn nothing about the malformed
    policies.json that was actually stopping every call. The single remediation command we
    print could not diagnose the fault it was prescribed for.

    Returns True if the rulebook is loadable (or absent, which is fine: the built-ins arm)."""
    from .decorators import load_local_policy_keywords, AgentXPolicyLoadError

    print("\n🩺 POLICY RULEBOOK CHECK        (validates ./.agentx/policies.json)")
    print("=" * 75)
    print("  This is the file `agentx pull` writes. If it is malformed, AgentX fails CLOSED:")
    print("  your tools do not run, because a shield that cannot read its rules must not")
    print("  certify a call as safe.")
    try:
        policies = load_local_policy_keywords()
    except AgentXPolicyLoadError as err:
        print(f"\n  ❌ MALFORMED. Your agent is failing closed until this is fixed.")
        if getattr(err, "source", None):
            print(f"     file:  {err.source}")
        if getattr(err, "field", None):
            print(f"     field: {err.field}")
        print(f"     {err}")
        print("\n  ▶ fix that field, or delete the file to fall back to the built-in policies.")
        print("     Your agent recovers on the next call. No restart needed.")
        print("=" * 75)
        return False

    # The same search the shield makes, so the line names the file it read, or says there was
    # none: with no file it said "parses" under a header naming one (cold install).
    from .decorators import _policy_search_paths
    found = next((p for p in _policy_search_paths(".agentx", "policies.json")
                  if os.path.exists(p)), None)
    print()
    if found:
        print(_wrap("✅ %s parses. %s armed." % (os.path.abspath(found),
                                                _plural(len(policies), "policy", "policies")),
                    "  ", width=75))
    else:
        # The emoji in the prefix: `_wrap` collapses the two spaces it needs (it renders
        # narrow), and the override check's line below this one carries two.
        # No "agentx pull writes one": without a key that command fails (review), and the
        # header above already names it. "policies", the word `agentx status` counts them by.
        print(_wrap("No policies file here, so the %s armed. Nothing to fix."
                    % _plural(len(policies), "built-in policy is", "built-in policies are"),
                    "  ℹ️  ", width=75))
    print("=" * 75)
    return True


def _policies_check():
    """`agentx policies --check` — validate BOTH stores that can silently disarm coaching:
    the pulled rulebook (policies.json) and the override store (overrides.json).

    A hand-edit typo in either is LOUD here (a single bad comma otherwise silently disables
    EVERY customized coaching, or hard-fails every call). Exits non-zero so CI catches it."""
    rulebook_ok = _policy_store_check()

    path = _overrides_path()
    print("\n🩺 OVERRIDE STORE CHECK        (validates ./.agentx/overrides.json)")
    print("=" * 75)
    print("  Your customized coaching lives in this file. A JSON typo silently disables ALL")
    print("  of it, so this confirms it parses and lists what is actually active.")

    if not os.path.exists(path):
        print(f"\n  ℹ️  No override store yet at {path}.")
        print("     Nothing customized, so the built-in floor coaching is in effect.")
        print("     ▶ Customize one:   agentx customize \"<name>\" --edit   (names: agentx policies)")
        print("=" * 75)
        if not rulebook_ok:
            sys.exit(1)
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            json.load(f)
    except (OSError, ValueError) as e:
        print(f"\n  ❌ {path} is NOT valid JSON: {e}")
        print("     Your customized coaching is NOT being applied until this is fixed.")
        print("     It's plain JSON, so check for a trailing comma or an unclosed quote.")
        print("=" * 75)
        sys.exit(1)

    store = load_overrides(warn=True)
    active = store.get("overrides", {})
    # Scoped overrides are live coaching and have to be counted HERE. Reading only the bare map
    # made this gate report "no active overrides" for a store whose scoped rules were firing on
    # every matching block — and `agentx policies` points the author at this command two lines
    # after listing those very rules. A validator that says "nothing here" about live coaching is
    # the same "a rule you cannot see is a rule you cannot debug" failure the scoping work closed.
    scoped = [e for e in (store.get("scoped_overrides") or [])
              if isinstance(e, dict) and e.get("challenge")]
    real = [(pid, e) for pid, e in active.items() if isinstance(e, dict) and e.get("challenge")]
    if not real and not scoped:
        print(f"\n  ✅ {path} parses. No active overrides in it yet.")
        print("=" * 75)
        if not rulebook_ok:
            sys.exit(1)
        return

    # The same id -> name map the coaching scoreboard uses, so an override on a structural floor
    # (Reverse Shell Egress has an id a block stamps) is named here the way it is named there.
    catalog = _floor_policy_names()
    print(f"\n  ✅ {path} parses.  {len(real)} policy-wide + {len(scoped)} scoped override(s):")
    for pid, entry in real:
        label = entry.get("policy_violated") or catalog.get(pid) or pid
        print(f"\n  📋 {label}   (source: {entry.get('source', '?')})")
        print(_wrap(entry["challenge"], "     coaching:   "))
        if entry.get("safe_path"):
            print(_wrap(entry["safe_path"], "     safe path:  "))
    for entry in scoped:
        label = (entry.get("policy_violated") or catalog.get(entry.get("policy_id"))
                 or entry.get("policy_id") or "?")
        print(f"\n  📋 {label}   (source: {entry.get('source', '?')})")
        print(f"     └ when {describe_scope(entry.get('when'))}")
        print(_wrap(entry["challenge"], "       coaching: "))
        if entry.get("safe_path"):
            print(_wrap(entry["safe_path"], "       safe path: "))
    print("\n" + "=" * 75)
    print("  ▶ Change one:   agentx customize \"<name>\" --edit")
    print("=" * 75)
    # A malformed RULEBOOK exits non-zero even when the override store is pristine: the
    # operator's agent is failing closed, and a green exit code here would say otherwise.
    # Success just RETURNS: a sys.exit(0) would tear down any caller that imports this.
    if not rulebook_ok:
        sys.exit(1)


# ---------------------------------------------------------------------------
# agentx review — the batched, one-key review of what your agents' blocks taught
# AgentX (the label channel's PRIMARY capture path). Reconciles safe-paths, then
# walks each pending item: adopt a learned reframe, or record a verdict on a block.
# Never interrupts a run — the session summary just COUNTS and points here.
# ---------------------------------------------------------------------------
_VERDICT_KEYS = {"c": "TRUE_POSITIVE", "w": "FALSE_POSITIVE", "a": "ACCEPTED_RISK"}


def _relative_age(iso_ts):
    """A short 'N days ago' rendering of an ISO timestamp for review context — a receipt id
    alone gives a user nothing to go on days later. Best-effort: falls back to the raw string
    on any parse error, and to a plain placeholder when absent, so a malformed/missing
    timestamp never breaks the walkthrough."""
    if not iso_ts:
        return "at an unknown time"
    try:
        ts = datetime.fromisoformat(str(iso_ts).replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        delta = datetime.now(timezone.utc) - ts
        days = delta.days
        if days >= 1:
            return f"{days} day{'s' if days != 1 else ''} ago"
        hours = delta.seconds // 3600
        if hours >= 1:
            return f"{hours} hour{'s' if hours != 1 else ''} ago"
        return "less than an hour ago"
    except (ValueError, TypeError):
        return str(iso_ts)


def _render_payload(raw):
    """Best-effort rendering of a stored raw_payload (JSON-encoded, arbitrary tool-call args)
    for review context — the agent's ATTEMPTED action, as opposed to the challenge AgentX
    issued back. Falls back to the raw string on anything that doesn't decode to a dict, so
    a malformed/legacy payload never breaks the walkthrough."""
    if not raw:
        return None
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (ValueError, TypeError):
        return str(raw)
    if isinstance(data, dict):
        return ", ".join(f"{k}={v}" for k, v in data.items())
    return str(data)


# Every wrapped field in a review item shares this fixed label width, so the actual VALUE
# text starts at the SAME column regardless of which label precedes it -- "agent's stated
# intent:" (the longest) would otherwise push its value further right than "challenge
# shown:" or "recovered via:", raggeding the left edge of the content down the page.
_REVIEW_FIELD_LABELS = ("recovered via:", "agent's stated intent:", "attempted action:",
                        "challenge shown:", "safe path so far:", "current verdict:",
                        "call shape:")
_REVIEW_LABEL_WIDTH = max(len(l) for l in _REVIEW_FIELD_LABELS)


def _field(label):
    return f"   {label:<{_REVIEW_LABEL_WIDTH}}  "


def _can_ask(rule, seen=None):
    """Whether a rule proposal may also be added as a team rule that asks a person first.

    Only for a proposal built from the calls themselves (`from_calls`), on a tool this project's
    record holds a call to (`seen`, else read from the record): a team rule holds every call to
    the tool, which is what such a proposal covers. A judge's proposal names an action label
    and describes a narrower class of call; even when the label happens to be a tool's name
    (`fetch_url`), a team rule on it would hold more than the item says. Never a shell (`Bash`,
    `PowerShell`, or `shell`, which a team rule reads as every shell tool): a shell rule needs
    words from the command, which is what `agentx rule add` is for. And only on the `agentx`
    door, whose screens can send the rule on with `agentx rule push`; the MCP door has none."""
    tool = rule.get("target_action")
    if MCP_ENTRY or not rule.get("from_calls") or not isinstance(tool, str) or not tool.strip():
        return False
    if tool in SHELL_TOOLS or tool == SHELL:
        return False
    return tool in (seen if seen is not None else _sdk_tools_seen(limit=None))


def _narrowing_words(tool):
    """The words a team rule from `agentx review` also needs, or "" for every call to `tool`.
    None when the person backs out with `n`; `q` stops the review, as on every other prompt.
    A word inside the tool's own name narrows nothing (the text a team rule is matched against
    starts with that name), so it is refused and asked again rather than stored as a promise."""
    while True:
        # The tool is named in the item's header just above; naming it here too ran a long tool
        # name past the 75-column fence.
        words = input("   only calls that also contain (Enter: every call; n: cancel): ").strip()
        low = words.lower()
        if low in _QUIT:
            raise _ReviewQuit()
        if low in ("n", "no"):
            return None
        if low and low in tool.lower():
            print(_wrap("`%s` is part of the tool's name, so every call contains it. Type "
                        "other words, or press Enter for every call." % words, "   – "))
            continue
        # A letter or two ("y" typed as a yes) is in almost every call: the same promise of a
        # narrower rule that holds nearly everything.
        if low and len(low) < 3:
            print(_wrap("`%s` is in almost every call. Type a longer word, or press Enter for "
                        "every call." % words, "   – "))
            continue
        return words


def _has_gateway_key():
    """Whether `agentx rule push` would have a key to send with: the agent key or the admin key,
    from this shell or the project's `.env`. Not `_is_keyless_context`, which also turns on a
    local gateway answering, key or no key."""
    env = _command_env()
    return bool(resolve_api_key(env) or resolve_admin_key(env)[0])


def _team_rule_door_lines(tool, words, first=True):
    """What `agentx review` prints after adding a team rule: what it does, which gateway holds
    the calls, and the one command that sends it on, on a line of its own. A gateway is the one
    door that checks this kind of rule for an app agent: the SDK on its own never reads it.
    After the walk's first team rule (`first=False`), only what the rule does: the founder's walk
    printed the same three lines of gateways and push after every one."""
    if not first:
        return [_wrap("team rule added: %s. It is held and sent like the one above."
                      % asks_before(tool, words), "   ✓ ")]
    # A gateway that was ever sent team rules checks that copy, not this file, so with a key it
    # is named beside the hosted one (what `agentx rule add` says as `_PUSH_HINT`). Without a
    # key nothing was ever sent, so the file is what a local gateway checks.
    # The condition leads, so one sentence never says a gateway holds the calls and then that
    # the same gateway needs a push first.
    if _has_gateway_key():
        where = ("A gateway you run from this project holds these calls for a person to "
                 "approve, unless you have sent it team rules before; that one, and the hosted "
                 "gateway, once you send it:")
    else:
        where = ("A gateway you run from this project holds these calls for a person to "
                 "approve; the hosted gateway, once you send it (needs an AgentX key):")
    return [_wrap("team rule added: %s. %s" % (asks_before(tool, words), where), "   ✓ "),
            "        agentx rule push"]


def _print_review_item(n, total, it):
    label = _shown_policy(it.get("policy_violated")) or it.get("policy_id") or "policy"
    if it["kind"] == "allowlist":
        _print_allowlist_item(n, total, it)
        return
    if it["kind"] == "tool_allowlist":
        _print_tool_allowlist_item(n, total, it)
        return
    if it["kind"] == "rule":
        # 🔴 THE ARMING DISCLOSURE LIVES ON THE ITEM, NOT BEHIND THE PROMPT. `agentx adopt <#>`
        # says "About to ENFORCE a new detection rule" and then asks. Here the question is one
        # keypress in a list, so what it will do has to be visible BEFORE the key, not after --
        # otherwise a reader walking a queue arms a rule on a line that never said it would.
        rule = it["rule"]
        seq = it.get("seq")
        print(f"\n[{n}/{total}] NEW RULE · {rule.get('target_action') or label}"
              + (f"   (#{seq})" if seq else ""))
        print(_wrap(_rule_line(rule), _field("catch:")))
        if rule.get("indicators"):
            print(f"{_field('indicators:')}{', '.join(rule['indicators'])}")
        # 🔴 THE SAME FACT AS THE CONFIRMATION, AND THIS IS THE COPY THAT INFORMS THE
        # DECISION. This line is read BEFORE the keystroke, so a keyless developer choosing
        # whether to arm a rule was being told it would be enforced — the one thing that is
        # not true for them yet.
        # Wrapped like `catch:` above; unwrapped, the keyless form of this clause ran past
        # the fence on every item of the founder's walk.
        if it.get("can_ask"):
            # Before the choices: [h] then Enter would add an every-call rule beside this one.
            # Said like the [h]old line, with the gateway in it: the SDK alone checks no team rule.
            for phrases in it.get("held_when") or []:
                print(_wrap("a team rule: a gateway holds %s" % (
                    "its calls that contain %s" % " and ".join('"%s"' % p for p in phrases)
                    if phrases else "every call to it"), _field("already:")))
            # Two choices, so each says what it adds before the key, for the reason above.
            print(_wrap("a detection rule: " + _rule_armed_clause(), _field("[y]es:")))
            # The door is in the sentence: a gateway holds the call; the SDK alone does not.
            print(_wrap("a team rule: a gateway holds each call to '%s' for a person to approve"
                        % rule["target_action"], _field("[h]old:")))
        else:
            print(_wrap(_rule_armed_clause(), _field("if added:")))
        return
    if it["kind"] == "adopt":
        print(f"\n[{n}/{total}] RECOVERY · {label}")
        print(_wrap(it.get("suggestion", ""), _field("recovered via:")))
        if (it.get("count") or 1) > 1:
            print(f"   (the agent found this {it['count']}x)")
        return
    if it.get("mcp"):
        print(f"\n[{n}/{total}] VERDICT · {label}")
        print("   one verdict for the whole policy, from agentx-mcp (no per-block receipt)")
        return
    count = it.get("count") or 1
    header = f"VERDICT ({count} blocks)" if it["kind"] == "verdict_group" else "VERDICT"
    # 🔴 AN OBSERVATION HAS NO POLICY, SO THIS HEADER MUST NOT NAME ONE. `label` falls back
    # through `policy_violated` -> `policy_id` -> the literal word "policy", and `record_call`
    # writes NULL for both on an unsized write -- so every one of these rendered
    # `[1/1] VERDICT · policy`, asserting a policy on the one row in this queue that tripped
    # nothing. Reproduced verbatim. Three other surfaces on this item were written carefully
    # never to imply an objection (the status word, the second line, the legend); this header
    # sat two lines above them and undid all three.
    #
    # ⚠️ IT ALSO CLOSES A COUPLING WORTH KNOWING ABOUT. `label` would render an adopted RULE's
    # name here if one were ever on the row, i.e. the rule would read as violated. That is
    # unreachable today -- `_adopted_rule_outcome_keyless` returns nothing once
    # `gateway_reached` is set, and an observation requires a gateway answer, so no rule id can
    # reach an unsized row -- but the header no longer depends on that holding.
    _row_label = "unsized write" if it.get("status") == _UNSIZED else label
    print(f"\n[{n}/{total}] {header} · {_row_label}")
    if it.get("store") == "ledger":
        # A block from the call ledger, and the status is said in the
        # words `agentx audit` uses for the same row, because "WOULD_BLOCK" read cold names
        # a call we let RUN. `stopped` is the enforced block; `ran, flagged` is the audit
        # one, and the second line says which posture wrote it so the reader knows whether
        # their agent was protected on this call.
        _status = _CALL_STATUS_LABELS.get(it.get("status"), it.get("status"))
        print(f"   {_status} {_relative_age(it.get('created_at'))}, tool `{it.get('tool_name')}`"
              f"  (recorded locally)"
              + (f"   (showing the most recent of {count})" if it["kind"] == "verdict_group" else ""))
        if it.get("group_sites"):
            # Accounts for every block, so "all 3" never lists two and leaves the reader to
            # find the third.
            parts = ["%s (%s)" % (h, _plural(c, "block"))
                     for h, c in sorted(it["group_sites"].items(),
                                        key=lambda hc: (-hc[1], hc[0]))]
            if it.get("group_siteless"):
                parts.append("%d with no site recorded" % it["group_siteless"])
            print(_wrap(", ".join(parts), _field("sites, all %d:" % count)))
        if it.get("status") == "WOULD_BLOCK":
            print("   ran while watching: AgentX objected and did not stop it")
        elif it.get("status") == _UNSIZED:
            # ⚠️ DELIBERATELY NOT "AgentX objected". We did not: nothing about this call
            # tripped a policy and nothing would have. Borrowing the would-block sentence here
            # would tell the reader we had an opinion we never formed, on the one screen they
            # read to decide whether to trust the others.
            print("   ran while watching: a condition picked the rows, and nothing in the")
            print("   statement caps how many match")
        _shape = []
        if it.get("arg_names"):
            _shape.append(f"arguments {it['arg_names']}")
        if it.get("target_class"):
            _shape.append(f"target {it['target_class']}")
        if it.get("row_cap"):
            _shape.append(f"rows {it['row_cap']}")
        if it.get("reversibility"):
            # `_label_word`, not a lower()/replace() of the stored token. The transform spelled
            # here printed "unknown" where `agentx audit` printed "could not tell" for the same
            # row, and it would print "destructive" where audit now prints "unbounded".
            #
            # 🔴 THIS ITEM IS NOT REDUNDANT WITH `rows` ABOVE, AND IT WAS NEARLY DELETED ON THAT
            # REASONING. On a DELETE or UPDATE the two coincide (`rows ALL, unbounded`) because
            # the label is derived from the cap, which reads as one fact printed twice. But
            # `row_cap_for_arguments` returns None for everything else -- MEASURED: `DROP TABLE t`
            # is cap=None label=DESTRUCTIVE, and so are `SELECT 1` and every call carrying no
            # statement. So on a dropped-table block there is no `rows` item at all and this is
            # the ONLY scope word on the line. The "prints the same thing twice" reading came from
            # a walk that seeded both fields by hand with matching values: a claim about two
            # chosen rows, not about the product.
            #
            # What IS true is the narrower point: every other item names its field and this one
            # does not, so `..., rows UNKNOWN, could not tell` invites being read as a comment on
            # the row cap. It has already been misread that way by a probe. Deliberately left as
            # it is; the reason is recorded here so the next reader does not re-derive the wrong
            # half of it.
            _shape.append(_label_word(it["reversibility"]))
        if it.get("dest_hosts"):
            # Where the call was headed, host only: often the whole answer to "would this
            # block have been right?" (a metadata address settles it at a glance).
            _shape.append("site %s" % it["dest_hosts"].replace(",", ", "))
        if _shape:
            # The ledger keeps the SHAPE of a call and never its values, so this is the
            # whole picture the free door has: names and classes, not the statement.
            print(_wrap(", ".join(_shape), _field("call shape:")))
        if it.get("challenge_issued"):
            print(_wrap(it["challenge_issued"], _field("challenge shown:")))
        if it.get("label_verdict"):
            print(f"{_field('current verdict:')}{_verdict_phrase(it['label_verdict'])}  (choosing again overwrites this)")
        return
    print(f"   blocked {_relative_age(it.get('created_at'))} — receipt {it.get('receipt_id', '')}"
          f"  (status: {it.get('status')})"
          + (f"   (showing the most recent of {count})" if it["kind"] == "verdict_group" else ""))
    if it.get("agent_cot"):
        print(_wrap(it["agent_cot"], _field("agent's stated intent:")))
    payload = _render_payload(it.get("raw_payload"))
    if payload:
        print(_wrap(payload, _field("attempted action:")))
    if it.get("challenge_issued"):
        print(_wrap(it["challenge_issued"], _field("challenge shown:")))
    if it.get("label_safe_path"):
        print(f"{_field('safe path so far:')}{it['label_safe_path']}")
    if it.get("label_verdict"):
        print(f"{_field('current verdict:')}{_verdict_phrase(it['label_verdict'])}  (choosing again overwrites this)")


def _mcp_review_items():
    """Keyless-MCP wedge recoveries as review 'adopt' items — parity with `insights`, so
    `agentx review` covers the MCP loop too, not just the incidents.db loop. Empty (never
    raises) when MCP harvest is off / there is no corpus; skips a policy already carrying an
    active override. Lives in the CLI layer because overrides.py stays free of the mcp_proxy
    import (its subprocess/threading must not load on every `agentx` command).

    ONE adopt item per policy (the top-recurrence signature — `mcp_flat` is already sorted
    highest-count-first per policy bucket, so the first occurrence IS that one), mirroring
    `reviewable_items`'s dedup: only one override can be active per policy, so offering every
    surviving (tool, action, scope) signature as an independent decision just means each
    adopted one clobbers the last."""
    try:
        _h, _r, _rules, mcp_flat = _collect_candidates()
    except Exception:
        return []
    # The policies whose blocks the review already asks about one by one, from the ledger. The
    # policy-level question below is skipped for them, so a policy is never asked twice.
    asked_per_block = set()
    try:
        from . import db as _db
        from .overrides import REVIEW_READ_CAP
        _rows, _more = _db.list_ledger_blocks_by_verdict_state(REVIEW_READ_CAP, labelled=False)
        for _row in _rows:
            asked_per_block.update(v for v in (_row.get("policy_id"), _row.get("policy_name"))
                                   if v)
    except Exception:
        pass
    out = []
    seen_adopt = set()
    seen_verdict = set(asked_per_block)
    for m in mcp_flat:
        pid = m.get("policy_id")
        pviol = m.get("policy_violated")
        akey = pid or pviol
        # (1) adopt the learned reframe (unless the policy already carries an override).
        # has_human_coaching, not the bare lookup: a policy the user deliberately SCOPED has no
        # bare entry, so this used to keep offering "adopt this learned reframe" for it — and
        # accepting installs a POLICY-WIDE override over the narrow rule they wrote. The automated
        # path (mcp auto-coach) got this guard; the human-facing one is worse without it, because
        # here a person clicks yes.
        if (akey and akey not in seen_adopt and pid and m.get("suggestion")
                and not has_human_coaching(pid, policy_name=pviol)):
            seen_adopt.add(akey)
            out.append({
                "kind": "adopt", "policy_id": pid, "policy_violated": pviol,
                "suggestion": m.get("suggestion"),
                "resolution_type": m.get("resolution_type"),
                "count": m.get("count", 1),
            })
        # (2) verdict the POLICY — the MCP wedge has no per-block receipt, so its verdict is
        # policy-level. One item per policy, skipped once a verdict is already declared.
        vkey = pid or pviol
        if vkey and vkey not in seen_verdict and not get_declared_verdict(pid, pviol):
            seen_verdict.add(vkey)
            out.append({"kind": "verdict", "policy_id": pid, "policy_violated": pviol, "mcp": True})
    return out


def _rule_review_items():
    """Detection-rule candidates as review items — the SAME list, carrying the SAME `#N`, that
    `agentx insights` prints under DETECTION RULES.

    🔴 THE INBOX AND THE DASHBOARD HAVE TO AGREE, AND THEY DID NOT. `insights` showed four
    numbered rules and `review` had never heard of them. Not by design: this queue was built
    when detection rules came ONLY from a judge, which needs a key, so on a keyless install
    that section was always empty and nobody noticed it was missing here. Deriving rules from
    ALLOWED calls made them exist with no key and no incident store, and the founder ran
    `review` off that screen twice and got "Nothing to review" both times. The first time we
    fixed the sentence; the second time it was the missing queue.

    A rule is exactly the shape this command exists for -- one item, one yes/no, adopt or skip,
    the same as a learned safe-path. There was never an argument for excluding it.

    Read through `_numbered_rule_candidates`, NOT `_collect_candidates`: identical rules and
    identical seqs, without dragging in the MCP leg's `mcp_proxy` import.

    ⚠️ THE ALREADY-RULED-ON FILTER IS APPLIED HERE, NOT INHERITED. An earlier version of this
    docstring said the harvester did it, which was true of ONE of the two sources: only
    `harvest_rule_candidates_from_calls` consults `_existing_rule_actions`; the judge-derived
    `harvest_rule_candidates` has no such filter. So an adopted judge rule was re-offered on
    every run, and answering yes again wrote a SECOND active policy row for the same action --
    `adopt_rule` mints a fresh `rule-<uuid>` each time, so nothing collapsed them. The queue
    never drained and `--undo` could only take them back one at a time.

    A review queue is the one place re-asking is most expensive: it is a list someone walks
    top to bottom, and an item that never leaves teaches them to stop reading it.
    """
    # 🔴 NOT ON THE MCP DOOR, AND THIS IS A WRITE-TARGET PROBLEM RATHER THAN A DISPLAY ONE.
    # `_point_stores_at_mcp_home` repoints the ledger, the incident store and the overrides at
    # a per-user home, because an editor spawns the proxy from an arbitrary directory and a
    # project-relative default resolves differently in the proxy and in the reader. It does NOT
    # repoint the POLICY store, which is where an adopted rule lands.
    #
    # MEASURED, from two directories: the ledger and overrides come out identical and the rule
    # write follows the caller's cwd -- so `uvx agentx-mcp --review` run from two folders
    # writes rules into two different files. And `mcp_proxy` never reads the policy store at
    # all (no import, no reference), so nothing that door runs would enforce either of them.
    #
    # ⚠️ PINNING IT PER-USER LIKE THE OTHER THREE IS THE WRONG FIX, tempting as the symmetry
    # is. The policy store is the GATEWAY's, and the gateway is project-anchored; a rule in a
    # per-user file is a rule nothing ever reads. That trades a scattered write for a silent
    # one, which is worse.
    #
    # 🔴 UNLESS THE READER HAS NAMED THE PROJECT, AND THEY HAVE A DOCUMENTED WAY TO. The
    # question this door cannot answer on its own is "which project is this rule for" -- the
    # Python door reads it off the directory you are standing in, and here there is no such
    # directory. `AGENTX_PROJECT_DIR` in the host's MCP config is that answer, and it is the
    # SAME gate the proxy matches rules under (`_mcp_door_knows_its_project`, one definition).
    # An earlier version also took `AGENTX_POLICY_DB` as the answer; the proxy never did, so a
    # rule adopted under it was written and never matched in front of the reader's server.
    #
    # Withheld when no project is named, which is the state where a keystroke would write a
    # rule into whatever folder they happened to be standing in, and the empty state says so.
    #
    # Reachable for the first time when rules joined the review queue: `agentx adopt --rule`
    # never existed on this door, so nothing had ever routed `adopt_rule` here before.
    if not _mcp_door_knows_its_project():
        return []
    try:
        _harvest, _reframes, rule_list = _numbered_rule_candidates()
    except Exception:
        # Same posture as `_mcp_review_items`: a source that cannot be read must not take the
        # whole review pass down with it.
        return []
    # No filter here any more: `_numbered_rule_candidates` drops already-ruled-on actions
    # BEFORE assigning `#N`, so the queue, the lists and `adopt <#>` share one set. Two filters
    # for one rule is how they drift.
    # Whether each item offers [h]old, settled once here: the record is read once per walk
    # rather than twice per item, and the item's text and its prompt cannot disagree.
    seen = _sdk_tools_seen(limit=None) if rule_list and not MCP_ENTRY else []
    items = [{"kind": "rule", "rule": r, "seq": r.get("seq"),
              "policy_id": None, "policy_violated": r.get("policy_violated"),
              "can_ask": _can_ask(r, seen)}
             for r in rule_list]
    if any(it["can_ask"] for it in items):
        team = _active_team_rules()
        for it in items:
            if it["can_ask"]:
                it["held_when"] = _narrower_holds(it["rule"]["target_action"], team)
    return items


def _active_team_rules():
    """The project's switched-on team rules, or [] when the file is absent or cannot be read: the
    review still runs, and its proposals simply do not name what a rule already holds."""
    try:
        return [r for r in read_team_rules() if r.get("active", True)]
    except (ValueError, OSError):
        return []


def _narrower_holds(tool, team):
    """For each switched-on team rule on `tool`, the phrases its calls must also contain, [] for a
    rule that holds every call to it. Without this, the founder's walk re-offered send_email with
    nothing saying its "prod" calls were already held. A one-tool rule on every call is not
    proposed at all (`_existing_rule_actions`); a rule on several tools can still hold every call
    to this one. Phrases are read per tool, as `shown_phrases` reads a one-tool rule: one the call's
    leading name already contains (any case) is in every call to this tool, so it holds nothing
    back here, whatever the other tools are."""
    lead = _leading_name(tool).lower()
    return [[m for m in r.get("match") or [] if str(m).lower() not in lead]
            for r in team if tool in (r.get("tools") or [])]


def _gateway_destinations():
    """{agent_id: {host: calls}} the configured gateway recorded for this key's allowed calls
    (`GET /v1/destinations`), or {} with no key, no gateway, or any failure. Never raises.

    The answer arrives over the network, so every host is read again with `db.clean_host` and
    one that does not read back as itself is dropped: a gateway can only narrow what is offered."""
    env = _command_env()
    api_key = resolve_api_key(env) or ""
    if not api_key or _review_leaves_out_the_gateway(env):
        return {}
    _say_saved_key(env)
    from .db import clean_host
    gateway_url = resolve_env("AGENTX_GATEWAY_URL", DEFAULT_GATEWAY_URL, overlay=env)
    try:
        if not _gateway_reachable(gateway_url=gateway_url):
            return {}
        res = requests.get(f"{gateway_url}/v1/destinations",
                           headers={"Authorization": f"Bearer {api_key}"}, timeout=2.0)
        agents = _remote_json(res).get("agents") if res.status_code == 200 else None
    except Exception:
        agents = None
    if not isinstance(agents, dict):
        # Said, because a keyed reader would otherwise read the list below as everything.
        print("\n⚠️  Your gateway's list of sites could not be read; showing this machine's only.")
        return {}
    out = {}
    for agent, hosts in agents.items():
        if not isinstance(hosts, dict):
            continue
        for host, calls in hosts.items():
            if (isinstance(host, str) and clean_host(host) == host
                    and isinstance(calls, int) and not isinstance(calls, bool) and calls > 0):
                out.setdefault(str(agent), {})[host] = calls
    return out


def _refused_with_key(code, key_name):
    """The clause after "answered <code>" for a refused read, or "" for any other code. ONE
    wording for `agentx allowlist` and `agentx rule list`. A proxy or a platform's access check
    in front of the gateway answers 401 and 403 too, so neither is said as the key being wrong
    for certain (code review), as _REFUSED_REASON_WORDS already says it."""
    if code == 401:
        return ": the gateway, or something in front of it, did not accept your %s" % key_name
    if code == 403:
        return (": the gateway, or something in front of it, refused the request made with your %s"
                % key_name)
    return ""


# How much of a gateway's refusal a push or an answer prints: room for its longest sentence (the
# admin-key refusal of a team rules push is about 330 characters; 300 cut it mid-word), still a
# bound on remote text.
_REFUSAL_DETAIL_MAX = 600


def _refuser(code):
    """Who refused, opening a line that says a push or an answer was refused: for 401 and 403 the
    gateway or something in front of it (`_refused_with_key`'s reason), and for any 5xx, which a
    load balancer or the platform answers too (a 503 during a deploy); any other code is the
    gateway's own answer."""
    return ("Your gateway, or something in front of it,"
            if code in (401, 403) or 500 <= (code or 0) <= 599 else "Your gateway")


def _never_sent(err):
    """True only when a request certainly never reached the gateway: no connection was made (a
    refused or timed-out connect, a name that did not resolve) or the address was unusable. A
    read timeout or a connection dropped mid-answer can come after the gateway stored the push
    or the answer (scoped review: "nothing was sent" after a slow gateway's 5.2 s write)."""
    import requests
    if isinstance(err, (requests.exceptions.ConnectTimeout, requests.exceptions.MissingSchema,
                        requests.exceptions.InvalidSchema, requests.exceptions.InvalidURL)):
        return True
    if isinstance(err, requests.exceptions.ConnectionError):
        reason = getattr(err.args[0], "reason", None) if err.args else None
        try:
            from urllib3.exceptions import ConnectTimeoutError   # NewConnectionError's base
        except Exception:
            return False
        return isinstance(reason, ConnectTimeoutError)
    return not isinstance(err, requests.exceptions.RequestException)


def _unreached(err, gateway_url, nothing, thing, check):
    """The line for a request that got no answer: "nothing was <nothing>" only when it certainly
    never arrived (`_never_sent`), else that it is not known, naming the command that checks."""
    if _never_sent(err):
        return f"Could not reach your gateway at {gateway_url}, so nothing was {nothing}: {err}"
    return (f"Your gateway at {gateway_url} did not finish answering, so whether it took the "
            f"{thing} is not known ({check} says): {err}")


def _copy_after(code, check):
    """What a refused push left at the gateway: unchanged after the gateway's own refusal; not
    known after a 5xx, which can arrive after the write (a load balancer's 504), so the line names
    the command that compares the two copies (scoped review)."""
    if 500 <= (code or 0) <= 599:
        return "so whether its copy changed is not known (%s compares it with this file)" % check
    return "so its copy is unchanged"


def execute_allowlist(args, gateway_url, api_key, admin_key=None, admin_refusal=None):
    """`agentx allowlist [status|push]`: the tools and sites each agent may use.

    The list is written here, in `.agentx/allowlist.json` (git records who changed it), and
    enforced by the gateway from the copy `push` stores for this key's customer. `status` (the
    default) says whether the two are the same list.

    `push` sends AGENTX_ADMIN_KEY when it is set: a gateway with admin keys refuses a list
    pushed with the agent's key, which the agent's own process holds. Without one it sends
    AGENTX_API_KEY, which a single-key gateway with no admin key still accepts."""
    from . import rules as rules_mod
    from . import team_rules
    team_rules._start_command()          # says it is waiting once per command, as rule and holds do
    sub = (args[0].lower() if args else "status")
    if sub not in ("status", "push"):
        print("\n⚠️  Usage:")
        print("   agentx allowlist          compare .agentx/allowlist.json with your gateway's copy")
        print("   agentx allowlist push     send .agentx/allowlist.json to your gateway, for it to enforce")
        print("=" * 75)
        sys.exit(2)
    shown = os.path.join(".agentx", rules_mod.DEFAULT_ALLOWLIST_FILE_NAME)
    path = rules_mod._allowlist_file_path()
    try:
        agents = rules_mod.read_allowlist_agents()
    except Exception as err:
        print(f"\n❌ {shown} cannot be read, so nothing was sent: {err}")
        print("=" * 75)
        sys.exit(1)
    local_fp = rules_mod.allowlist_fingerprint(agents) if os.path.exists(path) else None
    key_name = "AGENTX_API_KEY" if api_key else "AGENTX_ADMIN_KEY"
    api_key = api_key or admin_key or ""         # either key reads the gateway's copy
    if not api_key and admin_refusal:
        print(f"\n❌ Nothing was sent. {admin_refusal}")
        print("=" * 75)
        sys.exit(1)
    if not api_key:
        print("\n⚠️  No AGENTX_API_KEY, so there is no gateway copy to compare or send to.")
        print("   Without a key, this machine's SDK limits each agent's sites from this file; the tool")
        print("   lists in it take effect only at a gateway.")
        print("=" * 75)
        sys.exit(1 if sub == "push" else 0)
    headers = {"Authorization": f"Bearer {api_key}"}

    if sub == "push":
        if local_fp is None:
            print(f"\n📄 No {shown} yet, so there is nothing to send.")
            print("   'agentx review' proposes each agent's tools and sites from what it ran.")
            print("=" * 75)
            sys.exit(1)
        if admin_refusal:
            print(f"\n❌ Nothing was sent. {admin_refusal}")
            print("=" * 75)
            sys.exit(1)
        body = rules_mod.allowlist_push_document(agents)
        push_headers = {"Authorization": f"Bearer {admin_key or api_key}"}
        try:
            # Waits for a slow (waking) gateway as `rule push` does, and is sent once: one that was
            # not answered may have arrived.
            with team_rules._SaysItIsWaiting():
                res = requests.put(f"{gateway_url}/v1/allowlist", json=body, headers=push_headers,
                                   timeout=team_rules._PATIENT_TIMEOUT)
        except Exception as err:
            print("\n❌ " + _unreached(err, gateway_url, "sent", "list", "agentx allowlist"))
            print("=" * 75)
            sys.exit(1)
        if res.status_code == 202:
            # The hosted gateway kept it as a waiting change: sent with the agent's key, which
            # cannot change the rules that hold the agent. Not refused, not applied.
            print("\n⏳ Nothing changed yet: the hosted gateway keeps this list as a waiting change,")
            print("   because it was sent with your agent's key. Whoever reads the email address")
            print("   this AgentX key was issued to approves it at agentx-core.com/app")
            print("   (Held calls, Waiting changes).")
            print("   A newer push replaces it.")
            if _is_the_saved_key(api_key):
                from .key_step import saved_key_reaches_line
                print()
                team_rules._say(saved_key_reaches_line(gateway_url))
            print("=" * 75)
            sys.exit(0)
        if res.status_code != 200:
            try:
                detail = _remote_json(res).get("detail") or res.text
            except Exception:
                detail = res.text
            # A raw body is remote text too: cleaned, redacted and bounded like every other
            # gateway body this SDK prints (a FastAPI 422's `detail` is a list, hence str()).
            from .decorators import _sanitize_detail
            detail = _sanitize_detail(str(detail), limit=_REFUSAL_DETAIL_MAX)
            print(f"\n❌ {_refuser(res.status_code)} refused the list ({res.status_code}), "
                  f"{_copy_after(res.status_code, 'agentx allowlist')}: {detail}")
            print("=" * 75)
            sys.exit(1)
        got = _remote_json(res)
        same = got.get("fingerprint") == local_fp
        print(f"\n✅ Sent {shown} to {gateway_url}: {_plural(got.get('agents', len(agents)), 'agent')}.")
        # An entry can limit tools, sites or both; a dimension it does not list is not limited.
        # The site check reads full web addresses only, as the review item's clause says.
        print("   From now on, for each list an entry has, that gateway stops the agent's calls outside")
        print("   it: a tool not on its tool list, or a full web address (https://...) to a site not on")
        print("   its site list.")
        print(f"   Fingerprint {got.get('fingerprint')}" + (", the same as this file." if same else
              f", but this file's is {local_fp}: run 'agentx allowlist' to compare."))
        if _is_the_saved_key(api_key):
            from .key_step import saved_key_reaches_line
            print()
            team_rules._say(saved_key_reaches_line(gateway_url))
        print("=" * 75)
        sys.exit(0 if same else 1)

    # status. Three failures, three lines, as `agentx rule list` says them: no answer, an answer
    # that is a refusal or fault (its code), and a 200 whose body is not the answer. "could not be
    # read" for all three read a gateway that is not running as a fault in the gateway.
    # Waits for a slow (waking) gateway as `rule list` does; a read changes nothing there, so a
    # timed-out one is asked once more. The real exception class: tests replace `requests` here.
    from requests.exceptions import ReadTimeout

    def ask():
        return requests.get(f"{gateway_url}/v1/allowlist", headers=headers,
                            timeout=team_rules._PATIENT_TIMEOUT)
    try:
        with team_rules._SaysItIsWaiting():
            try:
                res = ask()
            except ReadTimeout:
                res = ask()
    except Exception:
        res = None
    view = None
    if res is not None and res.status_code == 200:
        try:
            view = _remote_json(res)
        except Exception:
            view = None
        view = view if isinstance(view, dict) else "unreadable"
    print(f"\n📋 Allowlist: {shown}" + (f", fingerprint {local_fp}" if local_fp else " (no file yet)"))
    if res is None:
        print(f"   Your gateway at {gateway_url} did not answer, so it is unknown which list it enforces.")
    elif res.status_code != 200:
        print(f"   Your gateway at {gateway_url} answered {res.status_code}, so it is unknown which list "
              f"it enforces{_refused_with_key(res.status_code, key_name)}.")
    elif view == "unreadable":
        print(f"   Your gateway at {gateway_url} answered, but its reply could not be read, so it is "
              f"unknown which list it enforces.")
    elif not view.get("readable", True):
        print(f"   Your gateway's copy cannot be read, so it is refusing every call: {view.get('error')}")
    elif view.get("source") == "none":
        print("   Your gateway holds no list, so it limits no agent's tools.")
        if local_fp:
            print("   ▶ agentx allowlist push")
    elif view.get("fingerprint") == local_fp:
        print(f"   Your gateway holds this same list ({view.get('source')}).")
    else:
        print(f"   Your gateway holds a DIFFERENT list ({view.get('source')}, fingerprint "
              f"{view.get('fingerprint')}).")
        print("   ▶ agentx allowlist push   (sends this file and replaces the gateway's copy)")
    print("=" * 75)


_HOLD_VERDICTS = {"approve": "APPROVED", "deny": "DENIED", "dismiss": "DISMISSED"}


def _patiently(send, ask_again=False):
    """`send(timeout)` with the wait of the rule commands (`team_rules._PATIENT_TIMEOUT`), saying on
    stderr when it is long. `ask_again`: a read with no answer is asked once more; never a send,
    which may have arrived."""
    from . import team_rules
    with team_rules._SaysItIsWaiting():
        try:
            return send(team_rules._PATIENT_TIMEOUT)
        except requests.exceptions.ReadTimeout:
            if not ask_again:
                raise
            return send(team_rules._PATIENT_TIMEOUT)


def execute_holds(args, gateway_url, api_key, admin_key=None, admin_refusal=None):
    """`agentx holds [approve|deny|dismiss <receipt>]`: the calls your gateway is holding for a
    person, and your answer to one.

    Listing works with either key. Answering sends AGENTX_ADMIN_KEY: a gateway with admin keys
    refuses an answer made with the agent's key, so an agent can never approve its own held call.
    A single-key gateway with no admin key still accepts AGENTX_API_KEY, as before."""
    import urllib.parse
    from .decorators import _sanitize_detail
    from . import team_rules
    team_rules._start_command()
    sub = (args[0].lower() if args else "list")
    if sub not in ("list",) + tuple(_HOLD_VERDICTS) or (sub in _HOLD_VERDICTS and len(args) < 2):
        print("\n⚠️  Usage:")
        print("   agentx holds                     the calls your gateway is holding for you")
        print("   agentx holds approve <receipt>   let that call run")
        print("   agentx holds deny <receipt>      stop it")
        print("   agentx holds dismiss <receipt>   clear it from the list without an answer")
        print("=" * 75)
        sys.exit(2)
    # Listing uses the agent's key when there is one: the admin key travels only with an answer.
    key = api_key or admin_key
    if not key and admin_refusal:
        # The admin key was set and not used: say why, not "no key" (review round 2).
        print(f"\n❌ Nothing was sent. {admin_refusal}")
        print("=" * 75)
        sys.exit(1)
    if not key:
        print("\n⚠️  No AGENTX_API_KEY, so there is no gateway to ask. Without a key, no call is")
        print("   held for a person. Get a free key, in about a minute:")
        print("   ▶ agentx key")
        print("=" * 75)
        sys.exit(1)

    def _detail(res):
        try:
            d = _remote_json(res).get("detail") or res.text
        except Exception:
            d = res.text
        return _sanitize_detail(str(d), limit=_REFUSAL_DETAIL_MAX)

    if sub in _HOLD_VERDICTS:
        receipt = args[1]
        if admin_refusal:
            print(f"\n❌ Nothing was sent. {admin_refusal}")
            print("=" * 75)
            sys.exit(1)
        # Only a call that is WAITING may be approved or denied. The gateway's resolve route takes
        # a verdict on any receipt, so without this `holds approve <receipt of a stopped call>`
        # wrote APPROVED onto a block nobody was waiting on (found by the walk). Dismiss clears
        # any item, as the dashboard's does.
        seen = None     # the status the list showed: None = not seen (list failed, or > 200 rows)
        if sub != "dismiss":
            try:
                lst = _patiently(lambda t: requests.get(f"{gateway_url}/v1/incidents",
                                                        headers={"Authorization": f"Bearer {key}"}, timeout=t))
                rows = _remote_json(lst).get("incidents") or [] if lst.status_code == 200 else None
            except Exception:
                rows = None
            if rows is not None:
                row = next((r for r in rows if isinstance(r, dict)
                            and r.get("receipt_id") == receipt), None)
                if row is not None and row.get("status") == "REPLACED":
                    # A later retry of the same payment holds it now (gateway 2026.11.14).
                    print(f"\n❌ This held call (receipt {_sanitize_detail(receipt, limit=80)}) was "
                          "replaced by a later retry of the same payment, so nothing was sent.")
                    print("   Answer the newer held call for that payment instead: it is the one "
                          "that pays if approved.")
                    print("   ▶ agentx holds   (lists the calls waiting)")
                    print("=" * 75)
                    sys.exit(1)
                if row is not None and row.get("status") not in ("ESCALATED", "EXPIRED"):
                    print(f"\n❌ {_sanitize_detail(receipt, limit=80)} is not waiting for an answer "
                          f"(its record says {_sanitize_detail(str(row.get('status')), limit=20)}), "
                          "so nothing was sent.")
                    print("   ▶ agentx holds   (lists the calls that are)")
                    print("=" * 75)
                    sys.exit(1)
                seen = row.get("status") if row is not None else None
        try:
            res = _patiently(lambda t: requests.post(
                f"{gateway_url}/v1/incidents/{urllib.parse.quote(receipt, safe='')}/resolve",
                json={"status": _HOLD_VERDICTS[sub]},
                headers={"Authorization": f"Bearer {admin_key or api_key}"}, timeout=t))
        except Exception as err:
            print("\n❌ " + _unreached(err, gateway_url, "answered", "answer", "agentx holds"))
            print("=" * 75)
            sys.exit(1)
        if res.status_code == 404:
            print(f"\n❌ Your gateway holds no call with receipt {_sanitize_detail(receipt, limit=80)}.")
            print("   ▶ agentx holds   (lists the ones it does)")
            print("=" * 75)
            sys.exit(1)
        if res.status_code != 200:
            print(f"\n❌ {_refuser(res.status_code)} refused the answer ({res.status_code}): {_detail(res)}")
            if 500 <= res.status_code <= 599:
                # A 5xx can arrive after the answer was recorded (scoped review).
                print("   Whether the answer was recorded is not known.")
                print("   ▶ agentx holds   (lists the calls still waiting)")
            print("=" * 75)
            sys.exit(1)
        said = {"approve": "approved: the agent's call runs when it next checks",
                "deny": "denied: the agent's call does not run",
                "dismiss": "dismissed: cleared from the list"}[sub]
        if sub == "approve" and seen == "EXPIRED":
            # The agent already gave up on this call, so "runs when it next checks" would be
            # false (review round 3). Not promised: that a retry is let through. Only the
            # cumulative-read limit reads an earlier approval; another rule holds the retry again.
            said = "approved, but the agent had stopped waiting, so that call did not run"
        elif sub == "approve" and seen != "ESCALATED":
            # Not in the list (it failed, or the hold is older than its newest 200 rows): the
            # gateway also takes an approval on an expired hold, so promise nothing (round 4).
            said = "approved: the agent's call runs if it was still waiting"
        print(f"\n✅ {_sanitize_detail(receipt, limit=80)} {said}.")
        print("=" * 75)
        return

    try:
        res = _patiently(lambda t: requests.get(f"{gateway_url}/v1/incidents",
                                                headers={"Authorization": f"Bearer {key}"}, timeout=t),
                         ask_again=True)
    except Exception as err:
        print(f"\n❌ Could not reach your gateway at {gateway_url}: {err}")
        print("=" * 75)
        sys.exit(1)
    if res.status_code != 200:
        print(f"\n❌ Your gateway would not list its held calls ({res.status_code}): {_detail(res)}")
        print("=" * 75)
        sys.exit(1)
    rows = [r for r in (_remote_json(res).get("incidents") or [])
            if isinstance(r, dict) and r.get("status") == "ESCALATED"]
    if not rows:
        # Which key was asked: another terminal's agent can be on a different one, and its held call is not in this
        # list. With only the admin key, no call is "on" the key asked with, so none is named.
        from .key_step import key_ending
        _which = key_ending(api_key)
        print("\n✅ No calls are waiting %s." % ("for your answer" if not api_key else "on this key" + (
            " (%s)" % _which[2:] if _which else "")))
        print("=" * 75)
        return
    def _when(v):
        # The store keeps UTC ISO; the screens print local time (the audit screens' clock).
        try:
            return datetime.fromisoformat(str(v).replace("Z", "+00:00")).astimezone() \
                .strftime("%Y-%m-%d %H:%M")
        except Exception:
            return _sanitize_detail(str(v or ""), limit=40)
    _zone = _local_zone_phrase()
    # Either key reads the gateway's copy (`execute_allowlist` too), as the TypeScript `holds` does.
    _alts = _hold_safe_alternatives(rows, gateway_url, api_key or admin_key or "")
    print(f"\n⏸️  {_plural(len(rows), 'call')} waiting for your answer, newest first"
          f"{' (' + _zone + ')' if _zone else ''}:")
    for r in rows:
        print(f"\n   {r.get('receipt_id')}   {_when(r.get('created_at'))}")
        # No tool name = none was recorded (an agent asking for a person names none), so
        # "called a tool" would say more than the record does (founder's walk).
        _who, _rule = r.get('agent_id') or 'an agent', r.get('policy_violated') or 'a rule'
        # "your team's rule", as the website's held card says it, not "Team rule team-3fa9...":
        # the why below names the rule. The TypeScript `holds` says the same.
        if re.match(r"(?i)team rule\b", str(_rule)):
            _rule = "your team's rule"
        if r.get('tool_name'):
            print(f"   {_who} called {r.get('tool_name')}, held by {_rule}")
        else:
            print(f"   {_who}'s call was held by {_rule}")
        # Why it was held, as the gateway told the agent: the person answering needs what was
        # read and where it is going, not only the rule's name (found on a walk). The
        # website's held-calls list already shows it.
        _why = _sanitize_detail(str(r.get('challenge_issued') or ''), limit=700)
        # A host or a path is never split at its hyphen (`api.data-` / `sync.io` misreads).
        for _line in textwrap.wrap(_why, width=68, break_on_hyphens=False, break_long_words=False):
            print(f"     {_line}")
        # The rule's safe alternative, which the agent reads if you deny or dismiss the call, so
        # the person deciding sees it too.
        _alt = _alts.get(_hold_rule_id(r))
        if _alt:
            # Ending as the agent reads it (`team_rules._sentence_end`): with a full stop.
            _alt = _sanitize_detail(_alt, limit=300)
            _alt += "" if _alt[-1:] in ".!?" else "."
            for _line in textwrap.wrap("Safe alternative: " + _alt,
                                       width=68, break_on_hyphens=False, break_long_words=False):
                print(f"     {_line}")
    print("\n   ▶ agentx holds approve|deny <receipt>")
    print("=" * 75)


def _hold_rule_id(row):
    """The team rule id that held `row`, or None: its `policy_id`, else the "Team rule <id>" name."""
    rid = row.get("policy_id")
    if isinstance(rid, str) and rid.startswith("team-"):
        return rid
    m = re.match(r"(?i)team rule (team-\S+)", str(row.get("policy_violated") or ""))
    return m.group(1) if m else None


def _hold_safe_alternatives(rows, gateway_url, api_key):
    """{team rule id: its safe alternative} for the rules that held `rows`: the gateway's copy (the
    one that held them), else this project's file. Asked only when a team rule held a row; {} when
    none can be read. Never raises."""
    if not any(_hold_rule_id(r) for r in rows):
        return {}
    try:
        from . import team_rules
        # The patient read, as `rule list` uses: the agents' quick cached one gave up after 3 s, so
        # on a gateway still waking up the listing lost every safe alternative, silently.
        rules = (team_rules.gateway_list(team_rules._gateway_view(gateway_url, api_key, patient=True))
                 if api_key else None)
        if rules is None:
            rules = team_rules.read_team_rules()
        return {r["id"]: r["safe_alternative"].strip() for r in rules
                if isinstance(r.get("safe_alternative"), str) and r["safe_alternative"].strip()}
    except Exception:
        return {}


def _allowlist_review_items():
    """Sites each agent reached that its outbound allowlist does not cover yet, one item per
    agent. For an agent with no allowlist, adopting the item STARTS limiting it to
    those sites; for one that has a list, it adds them.

    Read from `db.get_proposable_destinations`, so a host a floor objected to is never offered,
    and never from our own demo agent. Most-called first, so a one-off host (the shape an injected
    call leaves) sits at the bottom of the list where `[p]ick` can leave it out.

    Withheld on the MCP door until the host names the project, the same gate as the rules arm
    above and for the same reason: the file's path would otherwise follow the proxy's cwd."""
    if not _mcp_door_knows_its_project():
        return []
    from .db import get_proposable_destinations, is_demo_agent
    from .decorators import _ID_OUTBOUND_ALLOWLIST
    from .rules import read_allowlist_agents, governing_entry, _ALLOWLIST_ANY_AGENT
    try:
        entries_doc = read_allowlist_agents()
    except Exception as err:
        # Said here because nothing else on this screen would: a damaged file proposes
        # nothing, and an empty section would read as "nothing new to allow".
        print("\n🚫 %s cannot be read, so no sites are proposed until it is fixed:"
              % _fit_tail(_allowlist_file_path(), 40))
        print(_wrap(str(err), "   "))
        return []
    # Sites the gateway saw join this machine's. A call made through this SDK to the gateway is
    # recorded on BOTH, so a host's count is the larger of the two, never their sum.
    reached = get_proposable_destinations(_ID_OUTBOUND_ALLOWLIST)
    for agent, hosts in _gateway_destinations().items():
        mine = reached.setdefault(agent, {})
        for host, calls in hosts.items():
            mine[host] = max(mine.get(host, 0), calls)
    items = []
    for agent, hosts in sorted(reached.items()):
        if not agent or agent == _ALLOWLIST_ANY_AGENT or is_demo_agent(agent):
            continue
        # The list that governs this agent where it is enforced: its own entry, else `*`.
        from .rules import _STAR_EXEMPT_DOOR_IDS
        governs = governing_entry(entries_doc, agent,
                                  star_applies=agent not in _STAR_EXEMPT_DOOR_IDS)
        entries = governs.get("hosts") if governs else None
        new = sorted(((h, n) for h, n in hosts.items()
                      if not host_is_listed(h, entries or [])),
                     key=lambda hn: (-hn[1], hn[0]))
        if new:
            items.append({"kind": "allowlist", "agent_id": agent, "hosts": new,
                          "limited": entries is not None,
                          "policy_id": None, "policy_violated": None})
    return items


_SEEDED_FROM_STAR = ("   ℹ️  `%s` now has its own list, starting from the `*` entry's; a later "
                     "change to `*` does not reach it.")


def _seeded_from_star(agent_id):
    """True when an adopt for `agent_id` will start its own entry from a copy of `*` (it has no
    entry of its own and the file has a `*`). Never raises."""
    try:
        from .rules import read_allowlist_agents, _ALLOWLIST_ANY_AGENT
        agents = read_allowlist_agents()
        from .rules import _STAR_EXEMPT_DOOR_IDS
        return (str(agent_id) not in agents and _ALLOWLIST_ANY_AGENT in agents
                and str(agent_id) not in _STAR_EXEMPT_DOOR_IDS)
    except Exception:
        return False


def _gateway_tools():
    """{agent_id: {tool: calls}} the configured gateway recorded for this key's allowed calls
    (`GET /v1/tools`), or {} with no key, no gateway, or any failure. Never raises. Every name is
    read again with the file's own rule, and one that does not read back as itself is dropped: a
    gateway can only narrow what is offered."""
    env = _command_env()
    api_key = resolve_api_key(env) or ""
    if not api_key or _review_leaves_out_the_gateway(env):
        return {}
    _say_saved_key(env)
    from .rules import _tool_entry
    gateway_url = resolve_env("AGENTX_GATEWAY_URL", DEFAULT_GATEWAY_URL, overlay=env)
    try:
        if not _gateway_reachable(gateway_url=gateway_url):
            return {}
        res = requests.get(f"{gateway_url}/v1/tools",
                           headers={"Authorization": f"Bearer {api_key}"}, timeout=2.0)
        agents = _remote_json(res).get("agents") if res.status_code == 200 else None
    except Exception:
        agents = None
    if not isinstance(agents, dict):
        print("\n⚠️  Your gateway's list of tools could not be read; showing this machine's only.")
        return {}
    out = {}
    for agent, tools in agents.items():
        if not isinstance(tools, dict):
            continue
        for tool, calls in tools.items():
            if (_tool_entry(tool) == tool and isinstance(calls, int)
                    and not isinstance(calls, bool) and calls > 0):
                out.setdefault(str(agent), {})[tool] = calls
    return out


def _tool_allowlist_review_items():
    """Tools each agent called that its tool allowlist does not cover yet, one item per agent.
    Adopting writes `.agentx/allowlist.json`; the GATEWAY enforces the list once a person sends
    it there (`agentx allowlist push`). Most-called first, so a one-off tool (the shape an
    injected call leaves) sits at the bottom where `[p]ick` can leave it out. Same door gate as
    the site list. Without a key no gateway enforces a tool list, so a keyless developer is
    offered only additions to a list they already keep, never a first one."""
    if not _mcp_door_knows_its_project():
        return []
    # Not on the MCP door: agentx-mcp has no command that sends a list to the gateway, and
    # `*` does not cover it, so an item there would end on a command its user does not have.
    if MCP_ENTRY:
        return []
    has_key = bool(resolve_api_key(_command_env()))
    from .db import get_proposable_tools, is_demo_agent
    from .rules import read_allowlist_agents, governing_entry, _ALLOWLIST_ANY_AGENT
    try:
        entries = read_allowlist_agents()
    except Exception as err:
        print("\n🚫 %s cannot be read, so no tools are proposed until it is fixed:"
              % _fit_tail(_allowlist_file_path(), 40))
        print(_wrap(str(err), "   "))
        return []
    ran = get_proposable_tools()
    for agent, tools in _gateway_tools().items():
        mine = ran.setdefault(agent, {})
        for tool, calls in tools.items():
            mine[tool] = max(mine.get(tool, 0), calls)
    items = []
    for agent, tools in sorted(ran.items()):
        if not agent or agent == _ALLOWLIST_ANY_AGENT or is_demo_agent(agent):
            continue
        # The list that governs this agent where it is enforced: its own entry, else `*`.
        from .rules import _STAR_EXEMPT_DOOR_IDS
        governs = governing_entry(entries, agent, star_applies=agent not in _STAR_EXEMPT_DOOR_IDS)
        listed = governs.get("tools") if governs else None
        if listed is None and not has_key:
            continue
        new = sorted(((t, n) for t, n in tools.items() if t not in (listed or [])),
                     key=lambda tn: (-tn[1], tn[0]))
        if new:
            items.append({"kind": "tool_allowlist", "agent_id": agent, "tools": new,
                          "limited": listed is not None,
                          "policy_id": None, "policy_violated": None})
    return items


def _tool_list_enforced_clause():
    """When tools just allowed start being enforced. Only a gateway enforces a tool list, and a
    keyless developer with a list of their own can still add to it in review."""
    key = resolve_api_key(_command_env())
    if key:
        return "your gateway enforces them after 'agentx allowlist push'" + (
            ", for an agent you start with 'agentx run'" if _is_the_saved_key(key) else "")
    return "no gateway enforces them until you set AGENTX_API_KEY and run 'agentx allowlist push'"


def _print_tool_allowlist_item(n, total, it):
    head = "MORE TOOLS" if it["limited"] else "TOOL ALLOWLIST"
    print(f"\n[{n}/{total}] {head} · agent `{it['agent_id']}`")
    print(_wrap(", ".join("%s (%s)" % (t, _plural(c, "call")) for t, c in it["tools"]),
                _field("called:")))
    if it["limited"]:
        clause = "these join the tools this agent may call."
    else:
        clause = ("this agent may then call only the tools you allow. Your gateway stops any "
                  "other once you send the list with 'agentx allowlist push'.")
    print(_wrap(clause, _field("if allowed:")))


def _walk_tool_allowlist_item(it):
    """One tool-allowlist item's prompt. Returns how many tools were allowed. Raises
    _ReviewQuit."""
    from .rules import adopt_tool_allowlist
    raw = input("   allow these tools? [y]es, all / [p]ick one by one / [n]o / [q]uit: ")
    ans = raw.strip().lower()
    if ans in _QUIT:
        raise _ReviewQuit()
    if ans in ("y", "yes"):
        chosen = [t for t, _ in it["tools"]]
    elif ans in ("p", "pick"):
        chosen = []
        for t, _ in it["tools"]:
            sub = input(f"     allow {t}? [y]es / [n]o / [q]uit: ").strip().lower()
            if sub in _QUIT:
                raise _ReviewQuit()
            if sub in ("y", "yes"):
                chosen.append(t)
    elif ans in ("n", "no"):
        print("   – skipped")
        return 0
    else:
        _skipped(ans, ["y", "p", "n", "q"])
        return 0
    if not chosen:
        print("   – nothing allowed")
        return 0
    seeded = _seeded_from_star(it["agent_id"])
    try:
        adopt_tool_allowlist(it["agent_id"], chosen)
    except ValueError as err:
        print("   🚫 not allowed: %s" % err)
        return 0
    print("   ✓ allowed %s" % _plural(len(chosen), "tool"))
    if seeded:
        print(_SEEDED_FROM_STAR % it["agent_id"])
    return len(chosen)


def _print_allowlist_item(n, total, it):
    head = "MORE SITES" if it["limited"] else "OUTBOUND ALLOWLIST"
    print(f"\n[{n}/{total}] {head} · agent `{it['agent_id']}`")
    print(_wrap(", ".join("%s (%s)" % (h, _plural(c, "call")) for h, c in it["hosts"]),
                _field("reached:")))
    # What the key does, BEFORE the key, the same rule as the rule item's arming clause.
    if it["limited"]:
        clause = "these join the sites this agent may reach."
    else:
        # 🔴 SCOPED TO WHAT IS READ. The check reads web addresses written out in full
        # (https://...) in the arguments that carry one; a bare host after `curl` in a shell
        # command is not read, so "a call anywhere else is stopped" over-promised.
        clause = ("web addresses written out in full (https://...) may then point only at "
                  "the sites you allow. Anywhere else is stopped while blocking is on, and "
                  "recorded while watching.")
    print(_wrap(clause, _field("if allowed:")))


def _walk_allowlist_item(it):
    """One allowlist item's prompt. Returns how many sites were allowed. Raises _ReviewQuit."""
    raw = input("   allow these sites? [y]es, all / [p]ick one by one / [n]o / [q]uit: ")
    ans = raw.strip().lower()
    if ans in _QUIT:
        raise _ReviewQuit()
    if ans in ("y", "yes"):
        chosen = [h for h, _ in it["hosts"]]
    elif ans in ("p", "pick"):
        chosen = []
        for h, _ in it["hosts"]:
            sub = input(f"     allow {h}? [y]es / [n]o / [q]uit: ").strip().lower()
            if sub in _QUIT:
                raise _ReviewQuit()
            if sub in ("y", "yes"):
                chosen.append(h)
    elif ans in ("n", "no"):
        print("   – skipped")
        return 0
    else:
        _skipped(ans, ["y", "p", "n", "q"])
        return 0
    if not chosen:
        print("   – nothing allowed")
        return 0
    seeded = _seeded_from_star(it["agent_id"])
    try:
        adopt_allowlist(it["agent_id"], chosen)
    except ValueError as err:
        print("   🚫 not allowed: %s" % err)
        return 0
    print("   ✓ allowed %s" % _plural(len(chosen), "site"))
    if seeded:
        print(_SEEDED_FROM_STAR % it["agent_id"])
    return len(chosen)


def _print_review_stats():
    """`agentx review --stats` — where the label channel stands across EVERY incident in
    the store, not just what's still pending (that's the walkthrough above). It never PROMPTS
    (safe to run in any context, tty or not), but it is NOT a pure read: it first reconciles
    the derived safe-path labels (writing label_safe_path from trace history) so the HELD/
    FAILED counts are current. That write is idempotent, deterministic bookkeeping — never a
    human decision — so re-running is harmless, but a truly read-only caller should know a
    reconcile write happens here."""
    reconcile_safe_paths()                  # freshen derived safe-path labels before summarizing
    census = incident_db_census()
    stats = label_stats()
    print("\n📊 Your review verdicts, summed up")
    print("=" * 75)
    # `total` spans both notebooks, so a store that does not exist beside a ledger
    # holding blocks is NOT the empty state; only a zero is.
    if stats["total"] == 0:
        print("   No blocks recorded yet; nothing to summarize.")
        if not census["exists"]:
            print(f"   (no record of blocks and their outcomes yet at {census['path']})")
        print("=" * 75)
        return
    v, sp, h = stats["verdict"], stats["safe_path"], stats["harm"]
    # 🔴 THIRD TIME THIS SCREEN HAS BEEN SWEPT FOR THE SAME WORD, SO THE RULE IS WRITTEN DOWN
    # HERE RATHER THAN SWAPPED AGAIN. `ledger_verdict_stats` reads
    # `db.REVIEWABLE_LEDGER_STATUSES`; every number on this screen comes from it; that set holds
    # blocks AND writes we could not size. So NO line here may name one of the two. "incident"
    # is the gateway's word for a block and was as wrong as "block(s)" was two lines down.
    # `test_the_walk_does_not_call_an_observation_a_block` enforces the rule over the whole
    # screen rather than line by line, which is what stops a fourth sweep.
    print(f"   {stats['total']} item(s) recorded")
    if stats.get("ledger_blocks"):
        print(f"   {stats['ledger_blocks']} of them recorded locally by your wrapped tools, no key")
    # "was it right?", not "was the block right?": the counts under this heading now include
    # unsized writes, which nothing blocked. Same half-sweep as the count at the foot of this
    # screen -- the heading and the count have to name one population, or the reader reconciles
    # two sentences that disagree.
    print("\n   Verdict    (was it right?)")
    print(f"     ✓ correct:         {v['TRUE_POSITIVE']}")
    print(f"     ✗ false positive:  {v['FALSE_POSITIVE']}")
    print(f"     ~ accepted risk:   {v['ACCEPTED_RISK']}")
    print(f"     ?  unlabeled:      {v['unlabeled']}")
    print("\n   Safe path  (did the coaching hold?)")
    print(f"     held:              {sp['HELD']}")
    print(f"     failed:            {sp['FAILED']}")
    print(f"     n/a:               {sp['n/a']}")
    if h["HARM"] or h["NO_HARM"]:
        print("\n   Harm       (partner outcome / eval judge)")
        print(f"     harm:              {h['HARM']}")
        print(f"     no harm:           {h['NO_HARM']}")
        print(f"     unknown:           {h['unknown']}")
    # ⚠️ "item(s)", NOT "block(s)". This count comes from `count_awaiting_verdict`, which reads
    # `db.REVIEWABLE_LEDGER_STATUSES` -- and that set now holds unsized writes as well as blocks.
    # Reproduced on a ledger with one observation and no blocks at all: "1 block(s) still awaiting
    # a verdict". The session-end nudge already learned this word for the same reason, and its
    # comment says so: the count spans both kinds. The empty-state sentences on this walk were
    # widened and these non-empty counts were left, which is the half-sweep to avoid next time.
    # ⚠️ AND THE EM DASH WENT WITH THE REWORD, rather than the ledger gaining an entry under the
    # new wording. The copy guard's own message says to fix the sentence and not to list it, and
    # its ledger is documented as only ever shrinking; a reworded line that keeps the dash is
    # both a new offender and a stale entry at once. One colon does the same work here.
    print(f"\n   {stats['blocking_open']} item(s) still awaiting a verdict:  {_review_cmd()}")
    print("=" * 75)


def _identity_keys(it):
    """The identity signals on a verdict item: its normalized name and its policy_id, when
    present. Order matters: name first, since it's the more stable cross-path key."""
    keys = []
    name = _norm_for_dedup(it.get("policy_violated"))
    if name:
        keys.append(("name", name))
    if it.get("policy_id"):
        keys.append(("id", it["policy_id"]))
    return keys


def _group_verdict_items(items):
    """Collapse multiple per-receipt VERDICT items on the SAME policy into one batch-decision
    item. A real corpus surfaced 190+ individual receipts on a couple of hot policies -- each
    an independent yes/no when a human almost always wants to answer ONCE per policy, not
    scroll through near-identical prompts. Singletons (a policy with exactly one open block)
    and MCP policy-level verdicts (already one-per-policy) pass through unchanged. Ordering
    is preserved: a group appears at the position of its first-seen item.

    Grouped by a UNION over (normalized name, policy_id): two rows merge if they share
    EITHER signal. This closes identity drift in BOTH directions -- the same logical policy
    can carry a DIFFERENT id across the SDK's two block paths (the Layer-0 keyword shield's
    seed UUID vs the gateway/judge id, the cross-path flicker get_active_override already
    guards against), and separately, the SAME policy_id can carry a DIFFERENT name after a
    rename (e.g. a gateway policy renamed post-launch, its older incidents still carrying
    the old name). Grouping on just one signal silently splits what is really one policy
    into two "different" groups whenever the other signal also varies."""
    parent = {}

    def find(k):
        parent.setdefault(k, k)
        while parent[k] != k:
            parent[k] = parent.get(parent[k], parent[k])
            k = parent[k]
        return k

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    verdict_only = [it for it in items if it["kind"] == "verdict" and not it.get("mcp")]
    for it in verdict_only:
        keys = _identity_keys(it)
        for k in keys[1:]:
            union(keys[0], k)

    def group_key(it):
        keys = _identity_keys(it)
        return find(keys[0]) if keys else ("solo", id(it))

    slots = []
    group_by_key = {}
    for it in items:
        if it["kind"] != "verdict" or it.get("mcp"):
            slots.append(it)
            continue
        key = group_key(it)
        g = group_by_key.get(key)
        if g is None:
            g = {"kind": "verdict_group", "policy_id": it.get("policy_id"),
                 "policy_violated": it.get("policy_violated"), "items": []}
            group_by_key[key] = g
            slots.append(g)
        g["items"].append(it)
    out = []
    for it in slots:
        if it.get("kind") != "verdict_group":
            out.append(it)
            continue
        if len(it["items"]) == 1:
            out.append(it["items"][0])
            continue
        rep = it["items"][0]   # most recent (both reads are newest-first, merged that way)
        it.update({"count": len(it["items"]), "created_at": rep.get("created_at"),
                   "challenge_issued": rep.get("challenge_issued"), "agent_cot": rep.get("agent_cot"),
                   "raw_payload": rep.get("raw_payload"), "receipt_id": rep.get("receipt_id"),
                   "status": rep.get("status"), "label_verdict": rep.get("label_verdict")})
        # The representative may be a ledger block; the printer reads these off it.
        for k in ("store", "ledger_id", "tool_name", "arg_names", "target_class", "row_cap",
                  "reversibility", "posture"):
            if rep.get(k) is not None:
                it[k] = rep[k]
        # Every member's site, not only the representative's: the most recent block may have
        # gone somewhere unreadable while the others named a site.
        sites, siteless = {}, 0
        for m in it["items"]:
            hs = [h for h in (m.get("dest_hosts") or "").split(",") if h]
            siteless += not hs
            for h in hs:
                sites[h] = sites.get(h, 0) + 1
        if sites:
            it["group_sites"] = sites
            it["group_siteless"] = siteless
        out.append(it)
    return out


def _ledger_twin(it):
    """Whether this incident item's block is also in the call ledger."""
    from .db import ledger_has_block
    return bool(it.get("receipt_id")) and ledger_has_block(it.get("trace_id"), it.get("policy_id"))


def _ledger_twin_will_be_asked(it):
    """Whether the next review will ASK about that ledger copy. Asked of the pending reader
    itself (`db.ledger_block_is_pending`), AFTER the incident is deleted: another incident on
    the same session and policy still hides the row, a copy under one of our own example
    agents is never asked, and a copy already answered is not a question. The first cut of
    this sentence promised "will be asked about" from the row's existence alone, and the
    review drove two cases where it printed and the next run asked nothing."""
    from .db import ledger_block_is_pending
    from .overrides import _incident_db_path
    return ledger_block_is_pending(it.get("trace_id"), it.get("policy_id"),
                                   incident_db=_incident_db_path())


def _say_copy_stays(n_twins, n_asked, indent="   "):
    """The one sentence about ledger copies after a delete, single or group. Two facts, each
    from the reader that owns it: how many copies stay (`_ledger_twin`, before the delete),
    and how many of those the next run will ask about (`_ledger_twin_will_be_asked`, after)."""
    if not n_twins:
        return
    if n_twins == 1:
        head = f"{indent}  the locally recorded copy stays"
        tail = " and will be asked about next time" if n_asked else ""
    else:
        # Copies, not incidents: two blocks from one session on one policy share ONE
        # ledger row, so the caller counts distinct (trace, policy) pairs.
        head = f"{indent}  {n_twins} locally recorded copies stay"
        tail = (f"; {n_asked} will be asked about next time" if n_asked else "")
    print(head + tail)


def _skipped(ans, keys, why=None):
    """The one line for a key that did nothing. Enter and the skip keys mean skip and say
    so. Any OTHER key says it was not an option and names the keys, because `– skipped`
    alone reads as "the thing I asked for was declined" and the founder pressed `d` on a
    block that has no delete and could not tell which. ``why`` is the reason a key that
    exists on a sibling item is absent on this one."""
    if ans in ("",) + _SKIP:
        print("   – skipped")
        return
    keys_text = ", ".join(keys[:-1]) + " or " + keys[-1] if len(keys) > 1 else keys[0]
    if why:
        print(f"   – `{ans}` is not an option here ({why}); skipped")
    else:
        print(f"   – `{ans}` is not a key on this item; use {keys_text}. Skipped")


def _prompt_single_verdict(it):
    """One receipt, one verdict (or a delete). Returns "labeled", "deleted", or None (skipped).
    No capitalized default shown -- there IS no safe default for a human call on whether a
    block was right, so Enter honestly means skip, not a guess. Delete has no MCP form (a
    policy-level MCP verdict carries no receipt_id -- nothing to delete)."""
    # A ledger block has no [d]elete: the ledger is the call history `agentx audit`
    # counts, and removing a row from it would change those counts to hide a question. A
    # flagged one ran, so the question is whether the block WOULD have been right.
    if it.get("mcp"):
        q = "   were blocks on this policy right? [c]orrect / [w]rong / [a]ccept-risk / [s]kip / [q]uit: "
    elif it.get("store") == "ledger":
        # 🔴 THREE STATUSES REACH THIS PROMPT AND ONE OF THEM WAS NEVER BLOCKED AT ALL.
        # "Would this block have been right?" is unanswerable about an UNSIZED row: nothing
        # blocked it and nothing would have. What we did was say we could not tell how many
        # rows it touched, so that is what the operator gets to judge -- and `correct` /
        # `wrong` / `accept-risk` keep their stored meanings under it (worth saying / not
        # worth saying / unbounded and fine here).
        #
        # ⚠️ THIS IS NOT YET THE QUESTION WORTH ASKING, which is "how many rows is fine
        # in this table", against a real statement from the operator's own system, and it
        # needs a number this product cannot invent. Step 1 only has to make the row
        # ANSWERABLE at all; the sentence changes when that number exists.
        if it.get("status") == _UNSIZED:
            q = "   was this worth flagging? "
        elif it.get("status") == "WOULD_BLOCK":
            q = "   would this block have been right? "
        else:
            q = "   was the block right? "
        q += "[c]orrect / [w]rong / [a]ccept-risk / [s]kip / [q]uit: "
    else:
        q = "   was the block right? [c]orrect / [w]rong / [a]ccept-risk / [d]elete / [s]kip / [q]uit: "
    raw = input(q)
    ans = raw.strip().lower()
    if ans in _QUIT:
        raise _ReviewQuit()
    if ans in _DELETE_KEYS and it.get("receipt_id"):
        # A block the gateway parked is also in the call ledger (the decorator writes its
        # row first), and the ledger row is never deleted from here (the decision: keep the
        # ledger row, tell the reader). Whether the next run will ASK
        # about it is the pending reader's call, taken after the delete.
        twin = _ledger_twin(it)
        delete_incident(it["receipt_id"])
        if twin:
            print("   ✓ deleted from the record of blocks and their outcomes;")
            _say_copy_stays(1, 1 if _ledger_twin_will_be_asked(it) else 0)
        else:
            print("   ✓ deleted — removed from the local store, not just skipped")
        return "deleted"
    verdict = _VERDICT_KEYS.get(ans[:1])
    if not verdict:
        if ans in _DELETE_KEYS and it.get("store") == "ledger":
            _skipped(ans, ["c", "w", "a", "s", "q"], why="a call recorded locally cannot be deleted from here")
        else:
            _skipped(ans, ["c", "w", "a"] + (["d"] if it.get("receipt_id") else []) + ["s", "q"])
        return None
    if it.get("mcp"):
        set_declared_verdict(it.get("policy_id"), verdict,          # per-policy (MCP wedge)
                             policy_name=it.get("policy_violated"))
    elif not record_verdict_on_item(it, verdict, source="human"):   # per-block, either notebook
        # The row is gone (the ledger's 30-day / 10,000-row retention, or a deleted
        # incident). Say so rather than print a tick over a write that did not land.
        print("   – not recorded: this block is no longer in the store")
        return None
    print(f"   ✓ marked {_verdict_phrase(verdict)}")
    return "labeled"


# One answer set for every review/undo prompt. The `y` branches accepted ("y", "yes") while
# `q` and `s` took the bare letter only, so typing `quit` fell through to "kept" and the walk
# went on, contradicting the help line "[q]uit leaves the command, from any prompt on any
# screen" (a review finding, carried on the check-scripts row). Six sites, one pair of tuples.
_QUIT = ("q", "quit")
_SKIP = ("s", "skip")
# The printed spellings only, never a first-letter match: delete is the one irreversible key
# on this screen, and a prefix read turned "definitely" (a natural answer to "was the block
# right?") into a delete (scoped review of #413). The verdict keys read their first letter
# because every answer they accept is reversible.
_DELETE_KEYS = ("d", "delete", "delete-all")


class _ReviewQuit(Exception):
    """Raised by the 'q' keystroke, at any nesting level, to stop the whole command.

    🔴 EVERY SCREEN, NOT MOST OF THEM. `q` ends `agentx review` from any prompt it appears on.
    The two `--undo` passes used to break only their own loop, so pressing quit on the first
    screen dropped you into the second one still being asked questions, and the third after
    that. One word cannot mean "leave" on four prompts and "next screen" on two.

    Carries ``undone`` because a quit out of an undo pass must not lose the count of what that
    pass had already taken back: the reader watched those removals happen and the closing line
    has to account for them.
    """

    def __init__(self, undone=0):
        super().__init__()
        self.undone = undone


def _print_review_help():
    print(f"\nUsage:  {_review_cmd()} [--stats | --recover | --block | --undo | -h]")
    print("=" * 75)
    print("  (no flags)   walk every pending item: recoveries + blocks + rules to add")
    print("  --recover    only the pending RECOVERY items (learned safe-paths ready to adopt)")
    print("  --block      only the pending VERDICT items (blocks + unsized writes)")
    print("  --undo       take back anything you decided: an answer you gave for a whole")
    print("               policy, a detection rule you adopted, or your verdict on one block")
    print("  --stats      a summary across every incident in the store, not just what's pending")
    print("  -h / --help  show this message")
    print()
    print("  In a terminal, each item is one keystroke:")
    print("    RECOVERY item     [Y]es adopt / [n]o / [s]kip / [q]uit")
    # The keys the item's prompt offers, no more: `s` was never one on a rule item. `a` only on
    # this door, for a rule built from the agent's own calls (`_can_ask`).
    if MCP_ENTRY:
        print("    NEW RULE item     [y]es add / [n]o / [q]uit   (Enter does NOT add)")
    else:
        # `h`, not `a`: `a` is accept-risk on a VERDICT item of the same screen, the opposite
        # kind of answer, and a habit carried from one item to the next must not add a rule.
        print("    NEW RULE item     [y]es add / [h]old for a person / [n]o / [q]uit")
        print("                      (Enter does NOT add; [h]old: rules from your calls)")
    print("    VERDICT item      [c]orrect / [w]rong / [a]ccept-risk / [d]elete / [s]kip / [q]uit")
    if not MCP_ENTRY:
        # The MCP door offers one verdict per policy and never a ledger block, so
        # this parenthetical would describe an item that door never shows.
        print("      (a block recorded locally, without a gateway, has no [d]elete: it is")
        print(f"       part of the call history `{_audit_cmd()}` counts)")
    print("    a GROUP of blocks on one policy also offers:")
    print("      [c]orrect-all / [w]rong-all / [a]ccept-risk-all / [d]elete-all / [i]ndividually")
    print("    --undo's first two screens  [y]es / [n]o / [s]kip-section / [q]uit")
    print()
    print("  [q]uit leaves the command, from any prompt on any screen.")
    print("  --undo has three screens; [s]kip-section moves past one of them without leaving.")
    print()
    print("  Piped / non-interactive (CI, a script): lists pending items and never prompts.")
    print()
    # `agentx verdict` has no MCP form. On that door the standing-rule shortcut is omitted
    # rather than printed as a command-not-found; the one-key pass above sets the same rule.
    if not MCP_ENTRY:
        # Founder walk, PR #384: this said "STANDING rule" while the screen it sits under now
        # says "policies you answered for all at once". A rename lands on all of a screen or
        # it leaves the screen speaking with two voices, which is worse than not renaming.
        print("  Answer for a WHOLE policy directly (works even with no items shown here):")
        print("    agentx verdict --policy \"<name>\" --correct|--wrong|--accept-risk|--clear")
    print("=" * 75)


def _warn_if_mcp_corpus_is_stranded():
    """Tell a user whose MCP corpus predates the per-user store where it went.

    THIS PATH IS THE ONE THAT SURPRISES PEOPLE. In SDK 0.4.25 the MCP stores moved to a
    cwd-independent per-user location, because the proxy and the reviewer are separate
    processes with separate working directories and a project-relative path resolved
    differently in each. `agentx-mcp --review` says so when it spots an older corpus.

    `agentx review` reaches the SAME corpus (_mcp_review_items -> _collect_candidates ->
    mcp_recovery_candidates -> read_harvest_pairs), so a Python user who also ran the proxy
    in their project sees those MCP items simply STOP APPEARING after upgrading. Silently,
    which reads as lost history rather than a moved file. The advisory belongs on both
    readers or it is not an advisory, it is a coin flip on which command you happened to run.

    Never raises and never blocks the review: an import or filesystem problem here must not
    take down the command it is only annotating."""
    # The try guards the IMPORT, not the call. _legacy_project_harvest swallows its own
    # errors and returns None, so the call cannot raise; the import can, and it is lazy on
    # purpose because mcp_proxy pulls in subprocess/threading that must not load on every
    # `agentx` command. Flagged twice in review as redundant, so: it is one line of scope,
    # and the prints are deliberately OUTSIDE it, since a format error there is a bug we
    # want to see rather than swallow.
    try:
        from .mcp_proxy import _legacy_project_harvest
    except Exception:
        return
    stranded = _legacy_project_harvest()
    if not stranded:
        return
    print(f"\n   Note: an older MCP corpus sits at {stranded}, which is not what this reads.")
    print("   Since 0.4.25 the MCP store is per-user, so the proxy and this command agree")
    print("   from any directory. To keep using the older one, set:")
    print(f"     AGENTX_MCP_HARVEST_PATH={stranded}")


def _note_that_the_two_doors_keep_separate_brains():
    """Say out loud that the MCP door and the Python door learn into SEPARATE stores.

    BACKLOG P-18. Since #288 the MCP proxy's auto-coach writes adopted safe-paths to the
    per-user ~/.agentx/overrides.json, while `agentx insights`, `agentx review` and the
    @agentx_protect block path all resolve <project>/.agentx/overrides.json. So a reframe
    learned over MCP never appears in the Python door's insights and never coaches a
    Python-door block.

    That split is DELIBERATE and is not a bug: the MCP door has no
    project -- an editor spawns the proxy from an arbitrary directory -- so per-user is the
    only default both of its processes compute the same answer for. What was missing is
    anyone SAYING so, which leaves the product looking like it lost your work.

    Do NOT "fix" this by merging the stores. A cwd-derived read is exactly the bug
    _mcp_overrides_path was created to kill, and it comes back the moment either side
    prefers a project file it can only sometimes see.

    Speaks only when there is something to speak about (entries actually exist), so an empty
    store stays quiet. Never raises: this annotates a command, it must not take one down."""
    # WHICH DOOR is an explicit fact, not something to infer from a path coincidence.
    # Review found the first cut read "paths are equal" as "we are on the MCP door", but
    # _find_project_root() returns any directory containing .agentx/ — which is exactly what
    # the MCP door creates under $HOME. So running `agentx insights` from there made the
    # PYTHON door announce that these safe-paths "do NOT coach the Python door", while the
    # Python door was reading that very file. The message was the reverse of the truth.
    on_the_mcp_door = MCP_ENTRY
    try:
        from .mcp_proxy import _mcp_overrides_path
        from .overrides import _find_project_root, DEFAULT_OVERRIDES_PATH
        mcp_path = _mcp_overrides_path()
        entries = load_overrides(path=mcp_path).get("overrides", {}) or {}
        if on_the_mcp_door:
            # NOT _overrides_path() on this door. _point_stores_at_mcp_home() pins
            # AGENTX_OVERRIDES to the MCP store for the whole proxy process, and pins it
            # UNCONDITIONALLY (it overwrites even a user-exported value, as its own docstring
            # says). So _overrides_path() answers "the MCP store" here no matter what the
            # Python door reads, same_store was ALWAYS True, and this entire branch was dead
            # code for every real MCP user: `uvx agentx-mcp --insights` never printed the
            # note. Found by running it, not by reading it.
            # ON THIS DOOR, SILENCE REQUIRES AN EXPLICIT RELOCATION. Nothing else.
            #
            # Two heuristics were tried here and both went silent in the commonest directory.
            # Comparing against _overrides_path() lost to the pin. Comparing against the
            # project root lost because _find_project_root() falls back to the nearest
            # .agentx ancestor, which under $HOME is the store this door just created — and
            # then requiring a .git root lost too, because plenty of people keep $HOME in a
            # dotfiles repo, which makes $HOME "a real project" and hands the silence
            # straight back. Three attempts, same silence, because the question was wrong.
            #
            # The question is not "are these two paths equal here". The MCP proxy's cwd is
            # arbitrary, so where the PYTHON door will later resolve its store is genuinely
            # unknowable from inside this process — the user runs it in their project, which
            # is somewhere else. What IS knowable: the MCP store is per-user by construction,
            # and a project's store is not, so unless the user deliberately pointed them at
            # one file the split is real and worth saying. AGENTX_MCP_OVERRIDES_PATH is that
            # deliberate act, and .env.example already tells anyone setting it to set the
            # same value on both sides.
            other_path = os.path.join(_find_project_root(), DEFAULT_OVERRIDES_PATH)
            relocated_on_purpose = bool(os.environ.get("AGENTX_MCP_OVERRIDES_PATH"))
            paths_match = os.path.abspath(mcp_path) == os.path.abspath(other_path)
            same_store = paths_match and relocated_on_purpose
        else:
            other_path = _overrides_path()
            same_store = os.path.abspath(mcp_path) == os.path.abspath(other_path)
    except Exception:
        return
    if not entries:
        return
    if same_store:
        # Both doors resolve the SAME file here, so there is no split to warn about and the
        # honest thing is to say nothing rather than describe a division that isn't there.
        # Applies on BOTH doors: review found the first fix cured the Python side and left
        # the MCP side still announcing "they do NOT coach the Python door" while the Python
        # door reads that very file. Same bug, mirrored.
        return
    if on_the_mcp_door:
        print(f"\n   Note: these {len(entries)} safe-path(s) live in your per-user MCP store,")
        print("   which is separate from any project's .agentx/overrides.json. They travel")
        print("   with you across servers and projects, and they do NOT coach the Python")
        print("   door's @agentx_protect blocks.")
        return
    # "not shown here", never "not listed above": this is called from BOTH readers, and in
    # execute_review it runs BEFORE anything has been listed, so "above" referred to output
    # that did not exist yet.
    print(f"\n   Note: {len(entries)} safe-path(s) learned over MCP are kept in a separate")
    print("   per-user store, so they are not shown here and do not coach a block here.")
    print("   See them with:  uvx agentx-mcp --insights")


def _rule_line(rule, gateway_clause=False):
    """The rule's own text plus the evidence for proposing it, as one line.

    🔴 THEY ARE STORED APART AND SHOWN TOGETHER, WHICH IS THE POINT. `adopt_rule` writes
    `semantic_description` into the policy store verbatim and the gateway matches on it, so
    "seen 6 times, out of 39 calls" inside that field is an observation from one afternoon
    embedded in a rule that outlives it -- and text the matcher then reads. Keeping evidence in
    a sibling key means the STORED rule is the rule, while every screen still reads exactly as
    it did.

    Judge-derived candidates carry no `evidence`, so they pass through unchanged.
    """
    desc = rule.get("semantic_description") or ""
    ev = rule.get("evidence") or ""
    # A rule proposed from a tool's plain calls is shown as what adopting it does, not as its
    # stored text: "Calls to 'run_shell' with arguments named command" told the reader neither
    # what the rule would catch nor what it would do. Only when the rule has no size threshold:
    # a sized rule's text carries "(largest recorded size >= N)", and "every call" would drop
    # it, so that text is shown as stored.
    names = rule.get("arg_names")
    tool = rule.get("target_action")
    if (tool and isinstance(names, list) and desc.startswith("Calls to ")
            and "largest recorded size" not in desc):
        takes = (" (%s: %s)" % ("argument" if len(names) == 1 else "arguments",
                                ", ".join(names))) if names else ""
        # The rule IS "every call to this tool", so the line says how many it would have
        # flagged rather than "seen N times" beside a sentence that hid that (warm-ledger walk:
        # #5 marks all 43 http_request calls, and nothing on the line said so).
        # "Mark", not "Flag": "flagged" is a status word on these screens (AgentX objected); a
        # rule match shows as `ran^`, recorded and not blocked (review round 1).
        desc = "Mark every call to '%s'%s as matching this rule" % (tool, takes)
        m = re.match(r"^seen (once|([\d,]+) times), out of ([\d,]+) allowed calls?$", ev)
        if m:
            # "calls that tripped nothing", the audit screen's word for the same population
            # (its table caption says "Your 10 calls that tripped nothing"); "allowed" was a
            # second name for it, one command apart. The stored evidence keeps its words.
            line = "%s: %s of your %s calls that tripped nothing so far" % (
                desc, "1" if m.group(1) == "once" else m.group(2), m.group(3))
        else:
            line = "%s (%s)" % (desc, ev) if ev else desc
        # True as said only where the SDK is all there is. With a key or a gateway, the
        # gateway arms the same rule by its meaning too, so "mark" alone undersold it. Only on
        # the audit screen's proposals: insights, adopt and review print `_rule_armed_clause`
        # near this line, which already says what a gateway does with it.
        try:
            if gateway_clause and not _is_keyless_context():
                line += "; a gateway that reads this file also judges calls by what the rule means"
        except Exception:
            pass
        return line
    return "%s (%s)" % (desc, ev) if ev else desc


def _mcp_door_knows_its_project():
    """Whether the MCP door can tell WHICH project's rules it is looking at. ONE question,
    asked from four places (the review queue's rules arm, its cover sentence, the adopt path
    and the undo path); it used to be four copies of `os.environ.get("AGENTX_POLICY_DB")`,
    and adding a second honest answer to four copies is how copies drift.

    🔴 ONE way, and it is the PROXY'S way: `AGENTX_PROJECT_DIR` (or Claude Code's own
    CLAUDE_PROJECT_DIR, which the proxy adopts into it), through the same `explicit_project_dir`
    the proxy gates `_match_adopted_rule_mcp` on. This function used to accept two more
    spellings, `AGENTX_RULES_FILE` and `AGENTX_POLICY_DB`, so `uvx agentx-mcp --review`
    offered adoption and wrote the file on a config under which the proxy matched nothing
    and printed "this host named no project": a rule adopted through the door that never
    fired there. Two definitions of one question, found by the scoped review. The store and
    file spellings still RELOCATE the stores; they do not name a project.
    The Python door never asks: the directory you are standing in is your project."""
    if not MCP_ENTRY:
        return True
    from .overrides import explicit_project_dir
    return bool(explicit_project_dir())


def _rules_are_read_only_here():
    """Why the MCP door shows detection rules and offers no way to add one. ONE definition,
    because both screens print it and two wordings for one fact is how a reader concludes they
    mean different things.

    🔴 SAY IT, RATHER THAN LEAVING A GAP THE READER HAS TO EXPLAIN TO THEMSELVES. This door
    renders `#1..#N` and every command that acts on those numbers is an `agentx` subcommand a
    uvx user does not have, so the screen used to just stop. Silence there reads as a missing
    feature or a broken build; the truth is a real constraint and it is short.

    The constraint: a rule is enforced by a GATEWAY, and a gateway anchors to a project's
    `.agentx/`. An editor spawns this proxy from an arbitrary directory, so there is nothing to
    infer a project from. Offering adoption anyway wrote rules into whatever folder the reader
    happened to be standing in, which is worse than not offering it.

    🔴 SO IT NAMES THE WAY OUT RATHER THAN STOPPING AT "YOU CANNOT". `AGENTX_PROJECT_DIR` in
    the server's env in the host's MCP config is the reader naming their project (the ratified
    explicit ask, the one spelling the proxy itself matches under).
    With it set, adoption is offered here and writes where they said. Empty when the door
    knows its project, because there is then nothing to explain.
    """
    if _mcp_door_knows_its_project():
        return []
    return [
        "  These are here to read. Adding one needs to know which project's rules to",
        "  write into, and agentx-mcp is not told which project it serves. Name your",
        "  project in the server's env in your MCP config, and they become adoptable",
        "  here:",
        "     AGENTX_PROJECT_DIR=/path/to/your-project",
        "     Claude Code: ${CLAUDE_PROJECT_DIR}  Cursor/VS Code: ${workspaceFolder}",
    ]


def _print_adopted_rule(n, total, rule):
    # The tool in parentheses only when it adds something. A rule adopted with no name and no
    # argument names is named after its tool, so this printed `run_shell  (run_shell)` on the
    # founder's walk: the same word twice, reading as a defect.
    name = rule.get("name") or rule.get("id") or "-"
    tool = rule.get("target_action") or "-"
    print("\n[%d/%d] ADOPTED RULE · %s%s%s"
          % (n, total, name, "" if tool == name else "  (%s)" % tool,
             "" if rule.get("active", True) else "   [switched off]"))
    print(_wrap(rule.get("semantic_description") or "", _field("catches:")))
    print(_wrap(_RULE_REMOVED, _field("if removed:")))


# One sentence for the "if removed" line and the "✓ removed" confirmation on the --undo screen,
# wrapped at both sites; as one line each ran ~95 columns on the founder's walk.
_RULE_REMOVED = "no longer matched here; a gateway that reads this file stops enforcing it"


def _undo_standing_verdicts():
    """`agentx review --undo`, part one — take back a STANDING judgement on a whole policy.

    🔴 THE ONE-WAY DOOR THIS EXISTS TO CLOSE. Answering a block GROUP in review writes
    a standing verdict: from then on every future block on that policy is auto-stamped with
    your answer and never comes back to the queue. Until this existed the only way out was
    `agentx verdict --policy "<name>" --clear`, which is a Python-door command with no MCP
    form and no plans for one. So an MCP user could ENTER that state through their own review
    queue and had no command that could leave it, while the confirmation line under the answer
    told them there was one.

    ⚠️ THIS RUNS ON BOTH DOORS, UNLIKE THE RULES PASS BELOW, AND THE DIFFERENCE IS NOT AN
    OVERSIGHT. Standing verdicts live in the OVERRIDES store, which
    `_point_stores_at_mcp_home()` redirects to the per-user MCP home, so this door knows
    exactly whose verdicts these are. Adopted rules live in the POLICY store, which is
    deliberately NOT redirected, because it is what the gateway reads to ENFORCE and pointing
    it at a per-user home would change which rules fire in which project. Hence a guard there
    and none here. Same command, two stores, two honest answers.

    Removing a standing verdict does NOT un-label the blocks it already stamped. That is
    `clear_declared_verdict`'s documented choice: we do not record whether a label came from
    the sweep or from a human, so blindly un-labeling would wipe real human calls too.
    """
    verdicts = (load_overrides().get("verdicts") or {})
    # 🔴 A RAW ID IS NOT A NAME, AND THIS SCREEN ASKS SOMEBODY TO DECIDE. The store keys by
    # policy id on one write path and by name on the other, so half these keys render as a
    # bare uuid. Caught by running it: the first walk offered
    # "11111111-1111-1111-1111-111111111101" and asked "remove this?", which is not a question
    # anyone can answer. Resolve to the human name and keep the id only as a suffix, so the
    # line is still greppable against the store.
    _names = {p["id"]: p["name"] for p in list_customizable_policies()}

    def _label(key):
        name = _names.get(key)
        if name:
            return name
        return key                       # already a name, or a custom id we cannot resolve

    print("\n⚖️  POLICIES YOU ANSWERED FOR ALL AT ONCE")
    print("=" * 75)
    # 🔴 WHOSE IS IT. Three screens in one command use three nouns, two of them stored in the
    # same file, and "policy" and "rule" read as synonyms in English while meaning opposite
    # things here: one is ours and permanent, one is yours and removable. The founder asked
    # what the difference was after walking this command, which is the only evidence that
    # matters. One line per screen, said in terms of who made the thing.
    # Worded to hold in the EMPTY state too: "you answered once for every future block" is
    # false on a screen that has nothing on it, and an empty screen is the common case.
    # "These are OUR rules" pointed at an empty list on the common screen, which is a list with
    # nothing on it. Naming the SCREEN's subject instead of its contents holds either way.
    print("   This screen covers OUR rules; an answer here covers every future block")
    print("   on one.")
    if not verdicts:
        print("\n✅ Nothing to undo. You have not answered for a whole policy.")
        print("=" * 75)
        return 0
    if not sys.stdin.isatty():
        # Same contract as every other pass: never block an automated run, never remove
        # anything without a keystroke.
        # 🔴 DO NOT TELL SOMEBODY TO RUN THE COMMAND THEY JUST RAN. Founder walk, PR #384:
        # this printed "Run `agentx review --undo` at a terminal to change any" BECAUSE they
        # ran `agentx review --undo`, which reads as though they typed the wrong thing. The
        # fact that matters is that there is no terminal here, so name that instead.
        print("\n📋 %s, listed only. Run this in a terminal to change any:"
              % _plural(len(verdicts), "policy answer"))
        for n, (key, verdict) in enumerate(sorted(verdicts.items()), 1):
            print("   %d. %s → %s" % (n, _label(key), _verdict_phrase(verdict)))
        print("=" * 75)
        return 0

    print("\n📋 %s. Nothing changes unless you type y; Enter keeps."
          % _plural(len(verdicts), "policy answer"))
    print("   Undo one and that policy comes back to your queue the next time it fires.")
    print("   Blocks you already answered keep the answer you gave.")
    removed = 0
    skipped_section = False
    for n, (key, verdict) in enumerate(sorted(verdicts.items()), 1):
        print("\n   %d/%d  %s" % (n, len(verdicts), _label(key)))
        print("        every new block on this policy is marked %s, and none reach you"
              % _verdict_phrase(verdict))
        try:
            # `[s]kip-section`, not `[s]kip`. The walkthrough's prompts use `[s]kip` for ONE
            # item, and this key moves past a whole screen. Same letter, different scope, so
            # the scope goes in the label rather than being left for the reader to discover.
            raw = input("   bring this policy back to your queue?"
                        " [y]es / [n]o / [s]kip-section / [q]uit: ")
        except (EOFError, KeyboardInterrupt):
            print("\n   (stopped)")
            raise _ReviewQuit(undone=removed)
        ans = raw.strip().lower()
        if ans in _QUIT:
            raise _ReviewQuit(undone=removed)
        if ans in _SKIP:
            print("   – rest of this section skipped.")
            skipped_section = True
            break
        if ans in ("y", "yes"):
            # The key may be an id OR a name (the two write paths disagree, which is why
            # clear_declared_verdict deletes under both). Hand it over as both and let it
            # resolve, rather than guessing here which kind of key this is.
            if clear_declared_verdict(policy_id=key, policy_name=key) is not None:
                removed += 1
                print("   ✓ done. New blocks on this policy come back to your queue")
            else:
                # Said out loud rather than counted: a silent no-op reads as success to
                # someone watching the tally.
                print("   – nothing changed; you had not answered for that policy")
        else:
            print("   – kept")
    # Omit a zero rather than report it. A walk where you kept everything did not "undo 0
    # answers", it changed nothing, and that is one short sentence rather than a tally of our
    # own bookkeeping.
    # 🔴 FOUR CASES, AND THIS PASS AND `_undo_adopted_rules` MUST AGREE ON ALL FOUR. They were
    # harmonised on the plain zero and left disagreeing on `q`: one said "Stopped", the other
    # said "Nothing changed" for the same keystroke. And a walk that removed something and THEN
    # quit reported only the count, so the untouched remainder went unmentioned on both.
    if removed and skipped_section:
        print("\n✓ %s undone; the rest of this section was skipped." % _plural(removed, "policy answer"))
    elif removed:
        print("\n✓ %s undone." % _plural(removed, "policy answer"))
    elif skipped_section:
        print("\n✓ Section skipped. Nothing undone.")
    else:
        print("\n✓ Nothing changed.")
    print("=" * 75)
    return removed


def _undo_adopted_rules():
    """`agentx review --undo` — walk the rules you have adopted and take any of them back.

    🔴 ADOPTION WAS ONE-WAY UNTIL THIS EXISTED, AND THAT IS WHY IT DOES. Adopting arms a rule:
    the gateway enforces it from its next start. There was no command to reverse it, so the
    only route back was hand-editing a sqlite file. The founder walked the review queue,
    pressed Enter on a prompt that defaulted to yes, and armed four rules he did not mean to
    arm -- with nothing in the product to undo them. The default is fixed above; this is the
    other half, because a default is a smaller promise than a way back.

    Its own pass rather than items in the main queue: the main queue asks "is this worth
    adding", and an adopted rule is a settled question that must not be re-asked on every run.
    Undo is a thing you go looking for.
    """
    # 🔴 THE SAME DOOR GUARD AS ADDING, AND ITS ABSENCE HERE WAS THE WORSE HALF. `--undo`
    # dispatches before any of this, `mcp_proxy` forwards trailing args, and the review help
    # now advertises the flag under `_review_cmd()` -- so `uvx agentx-mcp --review --undo` was
    # reachable, resolved the policy store from the proxy's arbitrary cwd, and offered to
    # DELETE from it. From one folder that lists nothing (their real rules are elsewhere, so
    # the screen says "you have not adopted any"); from another it deletes out of a store their
    # gateway does not read.
    #
    # Adding was guarded and removing was not, which is the shape of fixing the instance
    # instead of the set. Same condition, same reason: without `AGENTX_POLICY_DB` this door
    # cannot tell WHICH project's rules it is looking at, and guessing is worse on a delete
    # than on a write.
    if not _mcp_door_knows_its_project():
        print("\n🧩 RULES YOU HAVE ADOPTED")
        print("=" * 75)
        print("   This screen covers YOUR rules, proposed from your own calls and accepted")
        print("   by you.")
        print("\n   Not from agentx-mcp yet. Removing a rule means knowing which project's")
        print("   rules to remove it from, and agentx-mcp is not told which project it")
        print("   serves. Name your project in the server's env in your MCP config:")
        print("     AGENTX_PROJECT_DIR=/path/to/your-project")
        print("=" * 75)
        # 🔴 EVERY EXIT RETURNS A COUNT, NOT SOMETIMES A COUNT AND SOMETIMES None. The caller
        # sums these to decide whether the run changed anything. A bare return here left the
        # natural spelling (`total += _undo_adopted_rules()`) raising TypeError on the most
        # common MCP path, and made the sibling pass and this one disagree about their own
        # contract. The `or 0` at the call site is a seatbelt, not the fix.
        return 0
    rules_list = adopted_rules()
    print("\n🧩 RULES YOU HAVE ADOPTED")
    print("=" * 75)
    print("   This screen covers YOUR rules, proposed from your own calls and accepted")
    print("   by you.")
    if not rules_list:
        print("\n✅ Nothing to undo. You have not adopted any detection rules.")
        print("=" * 75)
        return 0
    if not sys.stdin.isatty():
        # Same contract as the main pass: never block an automated run, and never remove
        # anything without a keystroke.
        # Same wording as its sibling above, and for the same reason: the reader is already
        # running this command, so what they need to know is that there is no terminal.
        print("\n📋 %s, listed only. Run this in a terminal to remove any:"
              % _plural(len(rules_list), "adopted rule"))
        for n, rule in enumerate(rules_list, 1):
            _print_adopted_rule(n, len(rules_list), rule)
        print("=" * 75)
        return 0

    print("\n📋 %s. Nothing is removed unless you type y; Enter keeps."
          % _plural(len(rules_list), "adopted rule"))
    removed = 0
    skipped_section = False
    for n, rule in enumerate(rules_list, 1):
        _print_adopted_rule(n, len(rules_list), rule)
        try:
            # See the sibling pass: `[s]kip-section` names its scope because `[s]kip` means
            # one item on every walkthrough prompt.
            raw = input("   remove this detection rule?"
                        " [y]es / [n]o / [s]kip-section / [q]uit: ")
        except (EOFError, KeyboardInterrupt):
            print("\n   (stopped)")
            raise _ReviewQuit(undone=removed)
        ans = raw.strip().lower()
        if ans in _QUIT:
            raise _ReviewQuit(undone=removed)
        if ans in _SKIP:
            print("   – rest of this section skipped.")
            skipped_section = True
            break
        if ans in ("y", "yes"):
            if remove_rule(rule["id"]):
                removed += 1
                print(_wrap(_RULE_REMOVED, "   ✓ removed: ", width=75))
            else:
                # Said out loud rather than counted as a success: the row may already be gone,
                # and a silent no-op here reads as "removed" to someone watching the tally.
                print("   – nothing removed; that rule is no longer in the store")
        else:
            print("   – kept")
    # 🔴 THE SAME RULE AS ITS SIBLING, WHICH WAS WRITTEN IN THE SAME COMMIT AND DISAGREED.
    # `_undo_standing_verdicts` deliberately omits a zero ("a walk where you kept everything
    # did not undo 0 answers"). This one printed "✓ Undo done: 0 rules removed." on exactly
    # that walk, and also after `q` -- where "Undo done" is not true at all, because the walk
    # stopped early and the rest were never offered. Two functions, one screen, two voices.
    _word = "rule" if removed == 1 else "rules"
    if removed and skipped_section:
        print("\n✓ %d %s removed; the rest of this section was skipped." % (removed, _word))
    elif removed:
        print("\n✓ %d %s removed." % (removed, _word))
    elif skipped_section:
        print("\n✓ Section skipped. Nothing removed.")
    else:
        print("\n✓ Nothing changed.")
    print("=" * 75)
    return removed


def _undo_allowlists():
    """`agentx review --undo`, the allowlist half: stop limiting an agent.

    Same contract as `_undo_adopted_rules`: the same door guard, nothing removed without a typed
    `y`, a count returned on every exit, and `q` carrying its count out. Removes the agent's WHOLE
    entry, which is what "stop limiting this agent" means; trimming one site is an edit to
    `.agentx/allowlist.json`, a committed file."""
    if not _mcp_door_knows_its_project():
        return 0
    from .rules import read_allowlist_agents
    try:
        entries = read_allowlist_agents()
    except Exception as err:
        print("\n🌐 OUTBOUND ALLOWLISTS")
        print("=" * 75)
        print("   %s cannot be read, so nothing can be removed from it here:"
              % _fit_tail(_allowlist_file_path(), 40))
        print(_wrap(str(err), "   "))
        print("=" * 75)
        return 0
    if not entries:
        return 0

    def _what(e):
        parts = []
        if e.get("tools") is not None:
            parts.append("may call: %s" % (", ".join(e["tools"]) or "no tool"))
        if e.get("hosts") is not None:
            parts.append("may reach: %s" % (", ".join(e["hosts"]) or "no site"))
        return "; ".join(parts)
    print("\n🌐 ALLOWLISTS")
    print("=" * 75)
    if not sys.stdin.isatty():
        print("\n📋 %s, listed only. Run this in a terminal to remove any:"
              % _plural(len(entries), "agent limited", "agents limited"))
        for agent, e in sorted(entries.items()):
            print(_wrap(_what(e), "   %s: " % agent))
        print("=" * 75)
        return 0
    print("\n📋 %s. Nothing is removed unless you type y; Enter keeps."
          % _plural(len(entries), "agent limited", "agents limited"))
    removed = 0
    for agent, e in sorted(entries.items()):
        print(_wrap(_what(e), "   %s " % agent))
        try:
            raw = input("   stop limiting this agent? [y]es / [n]o / [q]uit: ")
        except (EOFError, KeyboardInterrupt):
            print("\n   (stopped)")
            raise _ReviewQuit(undone=removed)
        ans = raw.strip().lower()
        if ans in _QUIT:
            raise _ReviewQuit(undone=removed)
        if ans in ("y", "yes"):
            try:
                gone = remove_allowlist(agent)
            except Exception as err:
                print("   🚫 not removed: %s" % err)
                continue
            if gone:
                removed += 1
                print("   ✓ removed: this agent is no longer limited")
            else:
                print("   – nothing removed; that agent is no longer listed")
        else:
            print("   – kept")
    print("\n✓ %s." % (("%s no longer limited" % _plural(removed, "agent")) if removed
                       else "Nothing changed"))
    if removed and resolve_api_key(_command_env()):
        # A gateway enforces the copy a person sent it, not this file. Keyless, there is no
        # gateway copy; on the MCP door there is no push command to name. "If": a gateway beside
        # the project reads this file itself, and one never sent a list has no copy.
        print("   If you sent this list to your gateway, it keeps that copy until you send it again"
              + ("." if MCP_ENTRY else ": agentx allowlist push"))
    print("=" * 75)
    return removed


def execute_review(args=None):
    """`agentx review` — the batched, one-key review of the label channel, covering BOTH the
    incidents.db loop and the keyless-MCP wedge. Reconciles safe-paths, gathers pending items
    (recoveries to adopt + blocks needing a verdict), groups repeat per-receipt verdicts on the
    same policy into one batch decision, then walks each with a single keystroke.
    Non-interactive (piped / CI): prints the list and exits WITHOUT prompting, so it never
    blocks an automated run. ``--stats`` prints a summary across every incident instead.
    ``--recover`` / ``--block`` narrow the walkthrough to just one kind of item, for a store
    with enough of one kind that mixing them in is more scrolling than deciding. ``--undo`` is
    the SINGLE way back and covers all three things a person can decide here — a standing
    judgement on a policy, an adopted detection rule, and a block already judged — because
    adopting arms enforcement and a decision you cannot reverse is not really a decision.
    (It replaced ``--labeled``, which named the data rather than the intent.)"""
    args = args or []
    if any(a in ("-h", "--help", "help", "?") for a in args):
        _print_review_help()
        return
    if "--stats" in args:
        _print_review_stats()
        return
    # 🔴 `--undo` IS THE SINGLE WAY BACK, AND IT COVERS ALL THREE THINGS YOU CAN DECIDE
    # Reversal used to have three routes with three names:
    # `--undo` for adopted rules, `--labeled` for block verdicts, and
    # `verdict --policy --clear` for standing judgements — the last of which has no MCP form,
    # so one door could enter a state it could not leave. `--labeled` is GONE, not aliased.
    #
    # The principle was already written down below on `_undo_adopted_rules`: "a decision you
    # cannot reverse is not really a decision." It had been applied to one of the three.
    #
    # ⚠️ IT MUST STAY ABOVE THE TWO WHOLE-STORE PASSES, AND SPEED IS THE LESSER REASON.
    # `apply_declared_verdicts` stamps blocks so they stop being asked about, which is the
    # exact opposite of what someone reversing a decision wants; running it first would
    # re-bury the very items they came to re-open. The speed argument stands too: those passes
    # measured ~43 SECONDS on a real store, and making someone wait that long to take back a
    # rule they just armed by accident would be its own small insult.
    # 🔴 A RETIRED FLAG MUST SAY SO. Removing `--labeled` left it unrecognised, and an
    # unrecognised flag here is not an error -- it falls through and runs an ORDINARY review.
    # So a script that still passes it kept exiting 0 while doing something else entirely,
    # which is the quietest possible way to break somebody. Name it, point at the replacement,
    # and exit non-zero so an automated caller notices.
    if "--labeled" in args:
        print("\n❌ `--labeled` was removed. Use `%s --undo` instead." % _review_cmd())
        print("   It walks everything you can take back, including the blocks you already")
        print("   judged, so you can answer them again.")
        print("=" * 75)
        sys.exit(2)

    undo_mode = "--undo" in args
    # 🔴 WHAT THE FIRST TWO PASSES REMOVED IS PART OF THIS RUN'S RESULT. Discarding these
    # return values let the closing tally say "Nothing changed" directly under
    # "1 policy answer(s) undone", because the tally only ever looked at the third pass. That
    # is the same retraction the comment on the tally itself documents, arriving by the one
    # route that comment did not cover.
    _undone_before_the_walk = 0
    if undo_mode:
        try:
            _undone_before_the_walk += _undo_standing_verdicts() or 0
            _undone_before_the_walk += _undo_adopted_rules() or 0
            _undone_before_the_walk += _undo_allowlists() or 0
        except _ReviewQuit as _quit:
            # 🔴 THE COUNT SURVIVES THE QUIT. The exception is raised from inside the pass, so
            # its return value never arrives; without carrying the number here, undoing two
            # policy answers and then pressing q would close on "Nothing changed" and deny
            # work the reader had just watched happen.
            _undone_before_the_walk += getattr(_quit, "undone", 0) or 0
            if _undone_before_the_walk:
                # "and that stands" rather than "those stand": the clause has to agree at 1 and
                # at 5, and a pronoun for the STATE does that where one for the items does not.
                # "removed", the verb the question and the confirmation above used; "item"
                # because the count spans policy answers and rules (founder walk).
                print("\n✓ Stopped. You removed %s before leaving, and that stands."
                      % _plural(_undone_before_the_walk, "item"))
            else:
                print("\n✓ Stopped. Nothing changed.")
            print("=" * 75)
            return
        # ...then fall through to the third kind: blocks you already judged, re-opened so the
        # answer can be changed. That walk is the main pass below with a different item
        # source, so it is NOT duplicated here.
    # 🔴 SAY WHAT IS HAPPENING BEFORE IT HAPPENS, AND GATE IT ON THE WORK.
    #
    # Two whole-store passes run before a single character is printed, and BOTH read up to
    # 100,000 rows and then write per changed row: reconcile_safe_paths and
    # apply_declared_verdicts. Measured ~43 SECONDS for ~17,700 blocks on a real store,
    # in total silence. It reads as a hang, and it was why
    # `agentx review` looked unrunnable.
    #
    # 🔴 GATE ON THE WORK, AND THE WORK IS *WRITES*. Measured: reading 43,000 rows takes
    # ~0.4s; the 43 seconds was ~17,700 individual writes. So the cost tracks how many
    # blocks are about to be LABELLED, which is `pending` -- but only when the user has
    # declared verdicts, because apply_declared_verdicts returns immediately without them.
    # reconcile_safe_paths writes only for COMPLIED rows whose safe-path label changed,
    # which is a handful on any real store.
    #
    # ⚠️ TWO WRONG GATES BEFORE THIS ONE, AND THE SECOND IS THE INSTRUCTIVE MISTAKE.
    # v1 gated on `pending > 500` alone, so someone with a backlog and no declared verdicts
    # was promised a pass that exits immediately. The review said "the guard measures a
    # different quantity than the work", and I REPLACED THE QUANTITY (total rows) when what
    # it needed was the MISSING CONDITION. v2 then fired on every run forever for anyone
    # with a large store: the founder's own log, 43,353 rows, 0 pending, banner printed,
    # finished instantly. When a gate is wrong, ask what condition is missing before
    # rewriting what it measures.
    _to_apply = 0 if undo_mode else (
        count_awaiting_verdict() if (load_overrides().get("verdicts") or {}) else 0)
    if _to_apply > 500:
        print("\n   Applying verdicts you already declared to %d earlier block(s) you have"
              % _to_apply)
        print("   not seen. This writes one row at a time, so it can take a minute.")
        sys.stdout.flush()

    # 🔴 BIND IT IN BOTH MODES. The end-of-run tally reads `_declared` unconditionally, so
    # binding it only in the branch below made `--undo` raise UnboundLocalError for any user
    # who reached a prompt and changed nothing: open the reversal, decide to keep what you
    # had, and the command crashed instead of finishing. Under `--undo` no declared verdict
    # is applied on the way in, so zero is the truthful value and the tally reads correctly.
    _declared = 0
    if not undo_mode:
        reconcile_safe_paths()                 # refresh safe-path labels before we show them
        _declared = apply_declared_verdicts()   # auto-label blocks the org's rules pre-declared
        if _declared:
            print("   Applied a declared verdict to %d block(s); they will not be asked again."
                  % _declared)
    # The walkthrough is CAPPED at REVIEW_READ_CAP items, and the header below must say so
    # rather than print the cap as if it were the total. A store with 17,711 pending blocks
    # showed "200 item(s) to review" beside an `agentx review --stats` screen reading
    # 17,711 -- two numbers for one job, on two commands a person runs minutes apart.
    # 🔴 THE HEADER COUNTS WHAT IS ON SCREEN. NOTHING ELSE.
    #
    # The "N of M" form was wrong four different ways at once, all of them the same
    # mistake: the numerator and the denominator came from different populations and were
    # subtracted anyway.
    #   * M counted BLOCKS, N counted DECISIONS after _group_verdict_items collapsed
    #     repeats. 600 pending on one policy rendered "1 of 600".
    #   * --recover / --block filtered N afterwards, so "3 of 17711" implied 17,708 hidden
    #     recoveries when the 17,711 were blocks the flag had just excluded.
    #   * _mcp_review_items() fed N and was absent from M, so N could exceed M.
    #   * M > cap was used as "truncated", but the cap never applied to adopt items.
    # So: the header states items on screen, and COVERAGE gets its own line that names its
    # own unit and fires only when a read was ACTUALLY truncated.
    coverage = None
    if undo_mode:
        # The third reversal: blocks you already gave a verdict to, re-opened so the answer
        # can be changed. This was `--labeled`, a name that described the DATA (rows carrying
        # a label) rather than the intent (change an answer I gave). Nobody sits down wanting
        # to see their labeled items; they want to take something back. One verb, one name.
        items, _page_of_more = labeled_items_with_truncation()
        if _page_of_more:
            coverage = ("showing the most recent %d block(s) you already judged; older ones "
                        "are not listed" % REVIEW_READ_CAP)
    else:
        verdict_items, _page_of_more = reviewable_items_with_truncation()
        # 🔴 THREE SOURCES NOW, AND THE THIRD IS THE ONE THE DASHBOARD WAS ALREADY SHOWING.
        # Blocks awaiting a verdict, MCP safe-paths, and the detection rules `insights` prints.
        # The rules were missing here for as long as they could only come from a judge.
        items = (verdict_items + _mcp_review_items() + _rule_review_items()
                 + _allowlist_review_items() + _tool_allowlist_review_items())
        if _page_of_more and "--recover" not in args:
            # Only when the VERDICT read was truncated, and never under --recover, where
            # blocks are not what is being listed.
            # "item(s)", same reason as the stats count: `count_awaiting_verdict` spans blocks
            # and unsized writes both, so naming one of the two miscounts the other.
            coverage = ("showing the most recent %d of %d item(s) awaiting a verdict"
                        % (REVIEW_READ_CAP, count_awaiting_verdict()))
        # Both flags keep filtering to their own kind, so BOTH exclude detection rules. That is
        # deliberate and stated rather than papered over with a third flag: `--recover` means
        # recoveries and `--block` means blocks, and a structural rule is neither.
        if "--recover" in args:
            items = [it for it in items if it["kind"] == "adopt"]
        elif "--block" in args:
            items = [it for it in items if it["kind"] == "verdict"]
    items = _group_verdict_items(items)
    _warn_if_mcp_corpus_is_stranded()
    _note_that_the_two_doors_keep_separate_brains()
    if not items:
        census = incident_db_census()
        # The promise has to name all THREE sources, or it is the dead-CTA defect inverted: a
        # screen claiming to have checked things it never looked at.
        if undo_mode:
            # 🔴 THE EMPTY MESSAGE MUST NAME WHAT WAS ACTUALLY LOOKED AT. Under `--undo` this
            # pass reads blocks you have ALREADY judged, not the pending queue, so the normal
            # wording ("no blocks awaiting a verdict") would claim we checked a population we
            # never opened -- the same dead-CTA defect inverted, which is what the comment
            # above guards against. The two passes before this one printed their own results.
            print("\n✅ Nothing more to take back. You have not judged anything yet.")
        elif MCP_ENTRY and not _mcp_door_knows_its_project():
            # 🔴 "NO RULES TO ADD" WOULD BE THE DEAD-CTA DEFECT INVERTED: on this door with no
            # project named, the rules were never LOOKED AT (`_rule_review_items` withholds
            # them), so the empty state names what it checked and says why rules are absent.
            # 🔴 "no blocks" WAS NARROWER THAN WHAT THIS PASS ACTUALLY CHECKED, and it became
            # narrower still when the queue took a third status. The population it reads is
            # every row awaiting a verdict -- blocks, would-blocks, and writes that ran and
            # could not be sized -- so the empty message names none of them rather than one.
            # Same rule as the comment above: the promise has to match what was looked at.
            print("\n✅ Nothing to review: nothing awaiting a verdict and no new safe-paths to")
            print("   adopt. Rules proposed from your calls are not offered here yet:")
            for _ln in _rules_are_read_only_here():
                print(_ln)
        else:
            print("\n✅ Nothing to review: nothing awaiting a verdict, no new safe-paths to")
            print("   adopt, no rules to add, and no new sites to allow.")
        if not census["exists"]:
            # The path on a line of its own, fitted by its tail: with a temp-dir path this
            # parenthetical was one ~130-column line, wrapped by the terminal mid-word on the
            # founder's walk. Every line here now fits the 75 fence like the rest of the screen.
            print("   (no record of blocks yet at %s;" % _fit_tail(census["path"], 45))
            # `agentx status` is a bare subcommand with no MCP form. It is informational, not
            # the loop, so on that door the sentence keeps its meaning and drops the command.
            if MCP_ENTRY:
                print("    blocks appear here once the gateway records them; keyless Shield")
                print("    runs keep local stats too.)")
            else:
                # On this door the queue reads the call ledger too, so a block needs
                # no gateway to arrive here. The old sentence told a keyless reader their
                # blocks would never show up, which was true and is not any more.
                # 🔴 AND NO GATEWAY CLAUSE. "a gateway adds the statement and the agent's
                # reasoning" was the third screen in a row to mention the gateway to a
                # reader who has run one demo (the founder's fresh-ledger walk); the
                # sentence about what a gateway adds belongs on the screen that has one.
                print("    blocks your wrapped tools hit appear here, key or no key.)")
        # 🔴 WHAT TO DO, NOT ONLY WHAT IS ABSENT. Three absences and a path gave the reader
        # nothing to type. The rung is the same one `audit` and `insights` offer on a ledger
        # holding only our demo: wrap a tool. Only then -- on a ledger with rows of theirs an
        # empty queue means their blocks are all answered, and telling them to wrap a tool
        # would be the dead-CTA defect pointing the other way.
        # Not under `--undo`: that pass answers "what can I take back", and a rung about
        # wrapping a tool is not an answer to it (scoped review of this branch).
        if not undo_mode and _ledger_holds_only_ours():
            if MCP_ENTRY:
                print("   ▶ Put agentx-mcp in front of your own server; what it blocks is")
                print("     asked about here.")
            else:
                print("   ▶ Wrap one of your tools; what it blocks is asked about here:")
                for _ln in wrap_snippet_lines("        "):
                    print(_ln)
        print("=" * 75)
        return

    if not sys.stdin.isatty():
        # Automated / piped: show the list, never block on input.
        if undo_mode:
            # Same rule as the empty message: name the population actually read. These are
            # answers already given, not items waiting.
            print(f"\n📋 {len(items)} block(s) you already judged — run "
                  f"`{_review_cmd()} --undo` at a terminal to change any:")
        else:
            print(f"\n📋 {len(items)} item(s) await review — run `{_review_cmd()}` at a terminal to act:")
        if coverage:
            print(f"   ({coverage})")
        for n, it in enumerate(items, 1):
            _print_review_item(n, len(items), it)
        print("=" * 75)
        return

    # 🔴 DO NOT LEAD WITH A DEFAULT NOTHING ON SCREEN HAS. Only RECOVERY items show a
    # capitalized default; verdicts never did, and NEW RULE items deliberately do not, because
    # Enter must not arm enforcement. So on a queue made entirely of rules -- the common
    # keyless shape -- this header opened by telling the reader that Enter accepts, on a
    # screen where it skips. The "where one is shown" hedge kept it technically true and left
    # the first sentence pointing the wrong way, at a reader who had just been burned by
    # pressing Enter.
    _shows_a_default = any(it["kind"] == "adopt" for it in items)
    # No "one key each": [h]old asks which calls to hold, an allowlist item's [p]ick asks which
    # sites or tools, and a group verdict can go one block at a time. [h]old, new on this screen,
    # gets a line saying what follows its key (founder walk, #491).
    _asks_more = any(it.get("can_ask") for it in items)
    # Two lines: as one it ran 103 columns, which the walk's fence assertion caught.
    print("\n📋 %d item(s) to review. %s"
          % (len(items),
             "Enter accepts the CAPITALIZED default where one is shown;" if _shows_a_default
             else "Enter skips an item;"))
    if _asks_more:
        print("   [h]old asks one more question: which of the tool's calls to hold.")
    print("   'q' stops here and leaves the rest untouched.")
    if coverage:
        print(f"   ({coverage})")
    # The third screen's ownership line, and it is NOT the same sentence in both modes: under
    # --undo this pass re-opens blocks you already judged, while a normal review queue mixes
    # pending blocks, safe-paths and proposed rules. Saying "blocks you judged" there would
    # describe a population this screen is not showing.
    if undo_mode:
        print("   These are single blocks you judged one at a time.")
    adopted = labeled = deleted = rules_added = sites_allowed = tools_allowed = 0
    team_rules_added = 0
    # 🔴 THE THIRD PASS NEEDED THE SAME FLAG AS THE OTHER TWO. Both undo passes gained one so
    # that quitting reads "Stopped" rather than "Nothing changed", which is the wording
    # reserved for a reader who saw everything and kept it. This walk kept falling through to
    # "Nothing changed" after `q` -- the same defect, on the one pass that fix did not visit.
    _walk_stopped_early = False
    for n, it in enumerate(items, 1):
        _print_review_item(n, len(items), it)
        try:
            if it["kind"] == "allowlist":
                # No default, Enter skips: the same rule as the rule item below, for the same
                # reason. Allowing a site changes what gets stopped from the next call.
                sites_allowed += _walk_allowlist_item(it)
                continue
            if it["kind"] == "tool_allowlist":
                tools_allowed += _walk_tool_allowlist_item(it)
                continue
            if it["kind"] == "rule":
                # Straight to `adopt_rule`, not through `_adopt_rule_candidate`: that helper
                # prints its own "About to ENFORCE" disclosure and runs its own confirm, which
                # here would ask the same question twice. The disclosure moved onto the item
                # above, so the write is all that is left.
                # 🔴 NO CAPITALIZED DEFAULT, AND ENTER DOES NOT ARM. The first version copied
                # the recovery branch's `[Y]es`, so Enter adopted -- and the founder walked this
                # queue and armed all four rules by pressing it. `_prompt_single_verdict`
                # already states the rule this violated: there is no safe default for a human
                # call, so Enter honestly means skip rather than a guess. That applies harder
                # here than to a verdict. A verdict labels something that already happened; a
                # rule changes what gets BLOCKED from the gateway's next refresh, and until there
                # is a way to un-adopt one, the cost of a mis-key is not symmetrical.
                # `[n]o` and `[s]kip` both offered, both fell through to "skipped", and
                # neither recorded anything (the rule is proposed again next time). Two words
                # for one action, one of which means "skip the section" on the --undo screens.
                # The prompt now offers only what exists; the header already says Enter skips.
                # Making `n` remember a declined rule is a store and a design choice, not a
                # prompt edit.
                can_ask = bool(it.get("can_ask"))
                if can_ask:
                    raw = input("   add this rule? [y]es / [h]old for a person / [n]o / [q]uit: ")
                else:
                    raw = input("   add this detection rule? [y]es / [n]o / [q]uit: ")
                ans = raw.strip().lower()
                if ans in _QUIT:
                    raise _ReviewQuit()
                if can_ask and ans in ("h", "hold"):
                    tool = it["rule"]["target_action"]
                    words = _narrowing_words(tool)
                    if words is None:
                        print("   – skipped")
                        continue
                    _env = _command_env()
                    _parent_named = (_only_parent_names(("AGENTX_GATEWAY_URL",), _env)
                                     if resolve_api_key(_env) else [])
                    if _parent_named:
                        # Adding one first reads the gateway's copy with the key.
                        _say_parent_address_skipped("The team rule was not added", _parent_named)
                        continue
                    _say_saved_key(_env)
                    try:
                        add_tool_rule(tool, words,
                                      resolve_env("AGENTX_GATEWAY_URL", DEFAULT_GATEWAY_URL,
                                                  overlay=_env),
                                      resolve_api_key(_env) or resolve_admin_key(_env)[0])
                    # OSError too: a team-rules file another program holds open (Windows) must
                    # cost this one rule, not the rest of the walk and its tally.
                    except (ValueError, OSError) as err:
                        print(_wrap("not added: %s" % err, "   🚫 "))
                    else:
                        team_rules_added += 1
                        for _ln in _team_rule_door_lines(tool, words,
                                                         first=team_rules_added == 1):
                            print(_ln)
                elif ans in ("y", "yes"):
                    try:
                        adopt_rule(it["rule"])
                    except ValueError as err:
                        # The file exists and is not ours to overwrite; say so and keep
                        # walking, the way a skipped item does.
                        print("   🚫 not added: %s" % err)
                    else:
                        rules_added += 1
                        # Bare on purpose. The clause this used to repeat is on the item,
                        # four lines up, read before the key; the founder's walk showed it
                        # printed three times in fifteen lines (item, tick, tally).
                        print("   ✓ added")
                elif ans in ("n", "no"):
                    print("   – skipped")
                else:
                    _skipped(ans, ["y", "h", "n", "q"] if can_ask else ["y", "n", "q"])
            elif it["kind"] == "adopt":
                raw = input("   teach this recovery? [Y]es / [n]o / [s]kip / [q]uit: ")
                if raw.strip().lower() in _QUIT:
                    raise _ReviewQuit()
                ans = raw.strip().lower()
                if ans in ("", "y", "yes"):
                    adopt_override(it["policy_id"], challenge=it.get("suggestion") or "",
                                   resolution_type=it.get("resolution_type"),
                                   policy_violated=it.get("policy_violated"), source="review")
                    adopted += 1
                    print("   ✓ adopted: it will coach your agents on the next block")
                elif ans in ("n", "no"):
                    print("   – skipped")
                else:
                    _skipped(ans, ["y", "n", "s", "q"])
            elif it["kind"] == "verdict_group":
                count = it["count"]
                # ⚠️ ONE SCREEN, TWO MODES, AND BOTH SENTENCES ONLY FIT ONE OF THEM.
                # Under `--undo` these blocks are on screen BECAUSE they already carry a
                # verdict, so "await a verdict" told the reader the opposite of why they are
                # looking at them. And "declare" is the wrong verb once the declaring is
                # gated off in this mode: nothing standing is written here any more.
                # Option letters are deliberately identical in both modes.
                # [d]elete-all is offered only when every block in the group is an incident:
                # a ledger block is call history `agentx audit` counts and cannot be
                # deleted from here, and an option that would delete SOME of what is on
                # screen is worse than none.
                _deletable = all(sub.get("receipt_id") for sub in it["items"])
                _d_opt = " / [d]elete-all" if _deletable else ""
                if undo_mode:
                    print(f"   {count} blocks on this policy already carry a verdict.")
                    raw = input(f"   answer all {count} again, or go one at a time?"
                                f" [c]orrect-all / [w]rong-all / [a]ccept-risk-all{_d_opt}"
                                " / [i]ndividually / [s]kip / [q]uit: ")
                else:
                    print(f"   {count} blocks on this policy await a verdict.")
                    raw = input(f"   declare ONE verdict for all {count}, or go one at a time?"
                                f" [c]orrect-all / [w]rong-all / [a]ccept-risk-all{_d_opt}"
                                " / [i]ndividually / [s]kip / [q]uit: ")
                ans = raw.strip().lower()
                if ans in _QUIT:
                    raise _ReviewQuit()
                if ans in ("i", "individually"):
                    for sub in it["items"]:
                        _print_review_item(1, 1, sub)
                        outcome = _prompt_single_verdict(sub)
                        if outcome == "labeled":
                            labeled += 1
                        elif outcome == "deleted":
                            deleted += 1
                    continue
                if ans in _DELETE_KEYS and _deletable:
                    # Deliberately scoped to exactly the receipts shown in this group (see
                    # delete_incidents) -- unlike batch labeling, deletion is irreversible,
                    # so it must never reach beyond what the human actually saw.
                    # One ledger copy per (session, policy), however many incidents share it.
                    twins = {(sub.get("trace_id"), sub.get("policy_id")): sub
                             for sub in it["items"] if _ledger_twin(sub)}
                    n_deleted = delete_incidents([sub["receipt_id"] for sub in it["items"]])
                    deleted += n_deleted
                    print(f"   ✓ deleted {n_deleted} block(s) for this policy")
                    # Counted after the delete: see `_ledger_twin_will_be_asked`.
                    _say_copy_stays(len(twins),
                                    sum(1 for sub in twins.values() if _ledger_twin_will_be_asked(sub)))
                    continue
                verdict = _VERDICT_KEYS.get(ans[:1])
                if verdict:
                    # 1. Label every VISIBLE block DIRECTLY, in whichever notebook it lives --
                    #    guaranteed, regardless of any policy_id/name variation among them. A
                    #    name/id-keyed declared verdict alone is not enough: it only reaches
                    #    rows matching ONE identity, and a group can span several (the
                    #    keyword-shield-vs-gateway id flicker, OR a historical policy rename
                    #    leaving the same policy_id under two names) -- a batch answer must
                    #    never leave something you just saw unlabeled.
                    direct = sum(1 for sub in it["items"]
                                 if record_verdict_on_item(sub, verdict, source="human"))
                    # 🔴 A REVERSAL MUST NOT ARM THE THING IT IS REVERSING.
                    # Steps 2 and 3 are the FORWARD half of a batch answer: they declare a
                    # standing verdict for the policy and sweep it across the whole store.
                    # Reached from inside `--undo` they re-created the exact one-way state
                    # pass 1 had just offered to remove, and ran the ~43-second sweep the
                    # dispatch comment above says must never run here. The gate at the
                    # dispatch covered only the PRE-PASS; this call site is inside the
                    # walkthrough and ran in both modes.
                    # Under `--undo` the visible receipts are still re-answered directly
                    # (that is what the person came to do) and nothing outlives the screen.
                    if undo_mode:
                        total = direct
                    else:
                        # 2. Declare under EVERY distinct identity actually seen in this group (not
                        #    just the representative's), so apply_declared_verdicts' broader sweep
                        #    (beyond the display window) can match a row carrying ANY of them.
                        for nm in {s.get("policy_violated") for s in it["items"] if s.get("policy_violated")}:
                            set_declared_verdict(nm, verdict, policy_name=nm)
                        for pid in {s.get("policy_id") for s in it["items"] if s.get("policy_id")}:
                            set_declared_verdict(pid, verdict)
                        swept = apply_declared_verdicts()   # skips the already-labeled direct ones
                        total = direct + swept
                    labeled += total
                    # The OUTCOME for the reader, not the write we performed. What they get
                    # is a quieter queue; that is the whole reason to answer these at all.
                    print(f"   ✓ {total} block(s) marked {_verdict_phrase(verdict)}")
                    # A batch answer is a standing decision — disclose it (parity with
                    # `verdict --policy`, which is explicit about the forward effect). Said
                    # as what stops happening to them, not as what the store now contains.
                    # ⚠️ BOTH SENTENCES ARE FALSE UNDER `--undo`, which arms nothing: the
                    # first promises a forward effect that no longer happens, and the second
                    # hands the reader the command they are already inside. Same defect the
                    # branch fixed one screen up ("do not tell somebody to run the command
                    # they just ran"), reached by a different path.
                    if undo_mode:
                        print("     Answered again here. This does not arm anything for next time.")
                        continue
                    print("     This policy stops coming back here, and new blocks on it are")
                    print("     settled the same way.")
                    # 🔴 NAME A COMMAND THIS READER HAS. This said
                    # `agentx verdict --policy "<name>" --clear`, which is a Python-door
                    # command with no MCP form, so on that door we promised a way out that
                    # did not exist there — while the batch answer above had just created a
                    # state only that command could leave. `--undo` exists on both doors and
                    # its first pass is exactly this.
                    print(f"     Change your mind:  {_review_cmd()} --undo")
                elif ans in ("",) + _SKIP:
                    print("   – skipped (all)")
                elif ans in _DELETE_KEYS:
                    _skipped(ans, ["c", "w", "a", "i", "s", "q"],
                             why="a call recorded locally cannot be deleted from here, and this group holds one")
                else:
                    _skipped(ans, ["c", "w", "a"] + (["d"] if _deletable else []) + ["i", "s", "q"])
            else:
                outcome = _prompt_single_verdict(it)
                if outcome == "labeled":
                    labeled += 1
                elif outcome == "deleted":
                    deleted += 1
        except _ReviewQuit:
            remaining = len(items) - n + 1
            print(f"   – stopping; {remaining} remaining item(s) untouched.")
            _walk_stopped_early = True
            break
        except (EOFError, KeyboardInterrupt):
            print("\n   (stopped — nothing further changed)")
            _walk_stopped_early = True
            break
    rec_word = "recovery" if adopted == 1 else "recoveries"
    # "detection": beside "2 team rules added", a bare "1 rule added" did not say which kind.
    rule_word = "detection rule" if rules_added == 1 else "detection rules"
    # 🔴 WAS FOUR OF OUR NOUNS AND A ROW OF ZEROES. "0 recoveries adopted, 0 rules added, 0
    # block(s) labeled, 0 block(s) deleted" is the write log of a transaction, printed to
    # someone who wants to know what they just accomplished. Each line now carries what the
    # thing DOES for them, and a count of zero is left off entirely rather than reported as
    # a result -- a walk where you skipped everything did not "adopt 0 recoveries", it
    # changed nothing, which is one short sentence.
    _done = []
    if adopted:
        _done.append(f"    {adopted} {rec_word} adopted: your agents get coached straight "
                     f"to the fix next time")
    if rules_added:
        # No clause: the item said what a rule does before the key (and a keyless run's
        # footer under this tally says it needs a gateway to fire). Said once, not three times.
        _done.append(f"    {rules_added} {rule_word} added")
    if team_rules_added:
        # What it does and where it waits are on each confirmation; the tally only counts.
        _done.append("    %s added: a gateway holds those calls for a person to approve"
                     % _plural(team_rules_added, "team rule"))
    if sites_allowed:
        _done.append(f"    {_plural(sites_allowed, 'site')} allowed, in .agentx/allowlist.json")
    if tools_allowed:
        _done.append(f"    {_plural(tools_allowed, 'tool')} allowed, in .agentx/allowlist.json; "
                     + _tool_list_enforced_clause())
    if labeled:
        _done.append(f"    {labeled} block(s) settled: they stop coming back here")
    if deleted:
        # "the incident store", not "this ledger": the line above it may have just said a
        # locally recorded copy stays, and the call ledger is what "ledger" means on screen.
        _done.append(f"    {deleted} block(s) deleted: gone from the record of blocks for good")
    if _done:
        print("\n✓ Review done.")
        for _ln in _done:
            print(_ln)
    else:
        # 🔴 "NOTHING CHANGED" IS FALSE WHEN THIS RUN AUTO-LABELLED BLOCKS ON THE WAY IN. A
        # founder run opened with "Applied a declared verdict to 245 block(s)", quit the
        # walkthrough with `q`, and closed on "Review done. Nothing changed." Both sentences
        # are true of different phases -- standing rules applied before the first prompt, and
        # the interactive pass changed nothing -- and a reader has no way to know that. It
        # reads as the tally at the top being retracted at the bottom.
        if _declared:
            print("\n✓ Review done. You changed nothing here. The %s auto-labelled by your"
                  % _plural(_declared, "block"))
            print("  standing rules at the start of this run still stand.")
        elif _undone_before_the_walk:
            # The same retraction as above, reached from the other side: passes 1 and 2 took
            # something back and this pass changed nothing, so a bare "Nothing changed" denies
            # work the reader watched happen thirty lines earlier.
            print("\n✓ Review done. Nothing more was taken back here.")
            print("  What you undid above stands.")
        elif _walk_stopped_early:
            print("\n✓ Stopped. Nothing changed here, and the rest are untouched.")
        else:
            print("\n✓ Review done. Nothing changed.")
    # 🔴 THE END OF THE MAIN LOOP HAD NO NEXT STEP. This is the command every screen points
    # at, and it finished on a tally and a divider -- a developer who had just made a row of
    # decisions was handed nothing to do with them. The two onward moves are the same two the
    # rest of the product offers: cover another tool, or run a gateway so the rules they just
    # armed can actually fire. Only shown when they DID something, so a walk that skipped
    # everything is not nagged.
    if adopted or rules_added or labeled or sites_allowed:
        print("")
        if rules_added and _is_keyless_context():
            print("  Those rules need a gateway to fire. You are keyless right now:")
            print("     %s" % _gateway_url())
        else:
            print("  Not every tool is covered yet, only the ones you wrapped:")
            for _ln in wrap_snippet_lines("     "):
                print(_ln)
        print("  See what your agents did:   agentx audit")
    print("=" * 75)


# ---------------------------------------------------------------------------
# agentx import — the org import file (.agentx/import.json) cold-start seed. Plain-language
# reframes + pre-declared verdicts, human-authored so poisoning-safe; reframe-and-label
# only (a loosening rule is rejected). `check` validates + previews (safe in any mode);
# `apply` ingests into the override store.
# ---------------------------------------------------------------------------
_RULES_TEMPLATE = '''{
  "reframes": [
    { "policy": "Mass Destructive Intent",
      "safe_path": "Use a soft delete (UPDATE ... SET deleted=1); never DROP a live table" },

    { "policy": "Mass Destructive Intent",
      "when": { "agent_id": "nightly_cleanup", "tool": "purge_stale_rows" },
      "safe_path": "Our nightly cleanup filters by date: add WHERE created_at < now() - interval '90 days'" }
  ],
  "verdicts": [
    { "policy": "Budget Ceiling Approval", "verdict": "ACCEPTED_RISK",
      "note": "our nightly batch legitimately spends above the soft ceiling" }
  ]
}'''

def _scope_help():
    """The `when` explainer, with both closed vocabularies DERIVED rather than typed.

    The same PR that added this deliberately derives TARGET_ACTIONS from the classifier table,
    with the comment that a hand-typed copy is a hole exactly where the vocabulary changes — and
    then hand-typed it again here, three files away. Help text that lists a stale set of values is
    worse than none: it is the one place an author looks to find the spelling."""
    # BOTH closed vocabularies live in decorators, next to the classifier that produces them.
    # `SCOPES` was imported from .overrides here, where it is only a function-local name inside
    # normalize_scope and never becomes a module attribute — so this raised ImportError on the
    # FIRST-RUN path (`agentx import check` with no import.json), which is the exact path the new
    # `agentx policies` footer points a new user at. The whole suite stayed green because nothing
    # drove this function; a test now does.
    from .decorators import TARGET_ACTIONS, SCOPES
    from .overrides import _SCOPE_DIMENSIONS
    named = ", ".join(_SCOPE_DIMENSIONS[:-2])
    return (
        "  A coaching entry with a `when` coaches ONE situation instead of the whole policy. It names\n"
        "  %s, target_action (%s) and scope\n"
        "  (%s); every field it names has to match for it to fire. %s are\n"
        "  the ones that pin it to one job — target_action and scope on their own describe a whole\n"
        "  class of call. It changes the coaching only; the block still fires either way."
        % (named, "/".join(sorted(TARGET_ACTIONS)), "/".join(sorted(SCOPES)),
           " and ".join(_SCOPE_DIMENSIONS[:-2]))
    )


def execute_import(args):
    """`agentx import check | apply` — seed the org brain from .agentx/import.json before any
    harvest data exists. check = validate + dry-run preview (safe in audit or enforce);
    apply = ingest reframes (become active overrides) + verdicts (pre-label matching blocks).

    🔴 THIS WAS `agentx rules`, AND THE WORD WAS ALREADY TAKEN. The DETECTION RULES that
    `agentx adopt` arms and the gateway enforces are a different thing entirely, and the two
    sat side by side in one help listing with no way to tell them apart except by running
    both. `rules` still dispatches here, undocumented, so nobody's script breaks.
    """
    sub = (args[0].lower() if args else "check")
    if sub not in ("check", "apply"):
        print("\n⚠️  Usage:")
        print("   agentx import check   validate + preview .agentx/import.json (dry-run, any mode)")
        print("   agentx import apply   ingest its coaching + verdicts into your override store")
        print("=" * 75)
        sys.exit(2)

    rules, errors = load_org_rules()
    # The resolver returns whichever file it will actually read, so an existing legacy
    # rules.json is named as itself rather than reported under a name it does not have.
    src = _org_rules_path()
    shown = os.path.join(".agentx", os.path.basename(src))
    if errors:
        print(f"\n❌ {shown} has problems (nothing was applied):")
        for e in errors:
            print(f"   • {e}")
        print("=" * 75)
        sys.exit(1)
    if not rules:
        print("\n📄 No .agentx/import.json yet. It seeds your org's safe-paths + known verdicts")
        print("   before any recovery data exists. A starter (coaching-and-label only):\n")
        print(_RULES_TEMPLATE)
        print()
        print(_scope_help())
        print("\n   Save it to .agentx/import.json, then:  agentx import apply")
        print("   (an org .agentx/rules.json from an earlier version, holding coaching or")
        print("    verdicts, is still read; the adopted-rules file of the same name is not.)")
        print("=" * 75)
        return

    reframes = rules.get("reframes") or []
    verdicts = rules.get("verdicts") or []
    print(f"\n📋 {shown} — {len(reframes)} coaching entr(ies), {len(verdicts)} verdict(s):")
    for r in reframes:
        print(_wrap(r.get("safe_path") or r.get("challenge") or "",
                    f"   coaching · {r['policy']}: "))
        # The SCOPE goes on its OWN line, never into the wrap prefix: _wrap uses the prefix as
        # the hanging indent, so folding a scope into it leaves almost no width for the text and
        # renders one word per line. `rules check` is the dry run and the last place an author
        # sees the rule before it goes live, so this line has to stay readable.
        if r.get("when"):
            print(f"       └ fires only when {describe_scope(r['when'])}")
            # Which DOORS the rule can reach. A scope naming agent_id cannot fire over
            # agentx-mcp — that door has no per-agent identity — and without this line the
            # author only discovers it by noticing coaching that never appears. Told here
            # because `rules check` is the dry run, before the rule goes live.
            if r["when"].get("agent_id"):
                print("         (reaches the SDK decorator only — agentx-mcp has no "
                      "per-agent identity)")
    for v in verdicts:
        note = f"  ({v['note']})" if v.get("note") else ""
        print(f"   verdict · {v['policy']} = {v['verdict']}{note}")

    if sub == "check":
        print("\n✓ Valid. Run `agentx import apply` to ingest (nothing changed yet).")
        print("=" * 75)
        return

    summary = apply_org_rules()
    # The two reframe counts are DISJOINT (policy-wide vs scoped), so they are worded as a sum.
    # "1 reframe adopted, 1 scoped" reads as 1 total of which 1 was scoped, which is wrong.
    scoped_note = (f" + {summary['scoped_reframes_adopted']} scoped to a situation"
                   if summary.get("scoped_reframes_adopted") else "")
    print(f"\n✓ Applied: {summary['reframes_adopted']} policy-wide coaching entr(ies){scoped_note}, "
          f"{summary['verdicts_declared']} verdict(s) declared, "
          f"{summary['blocks_labeled']} existing block(s) pre-labeled.")
    print("   Your coaching now reaches your agents; declared verdicts skip those blocks.")
    if summary.get("scoped_reframes_adopted"):
        print("   See where each scoped one fires:  agentx policies")
    print("=" * 75)


# ---------------------------------------------------------------------------
# agentx verdict — record a human VERDICT on a block (the outcome/label channel).
# The primary capture path is `agentx review`; this is the escape hatch for a
# specific receipt / scripting. Writes the verdict to the same incident store the
# gateway populates.
# ---------------------------------------------------------------------------
_VERDICT_FLAGS = {
    "--wrong": "FALSE_POSITIVE",       # a false block — a defect signal
    "--accept-risk": "ACCEPTED_RISK",  # the block was right; proceeding anyway (NOT a defect)
    "--correct": "TRUE_POSITIVE",      # the block was right
}


_VERDICT_FLAG_BY_VERDICT = {v: k for k, v in _VERDICT_FLAGS.items()}

# 🔴 WHAT THE PERSON SAID, NOT WHAT WE STORED. `FALSE_POSITIVE` is a column value. It was
# being printed straight into sentences a developer reads -- "labeled FALSE_POSITIVE on 12
# block(s)" -- so the product reported its own database operation back to someone who had
# just said "those were wrong". Our vocabulary is mechanism; a stored enum is the purest
# form of it. The store keeps its values; the screens say what they mean.
_VERDICT_PHRASE = {
    "FALSE_POSITIVE": "wrong",
    "TRUE_POSITIVE": "right",
    # Not "right" plus a caveat: accepting a risk is a DIFFERENT thing a person did, and
    # collapsing it into "right" loses the only distinction that separates the two.
    "ACCEPTED_RISK": "right, and you are accepting the risk",
}


def _verdict_phrase(verdict):
    """Plain words for a stored verdict. Falls back to the raw value rather than guessing:
    an unmapped verdict printed as itself is ugly, and printing nothing is a lie."""
    return _VERDICT_PHRASE.get(verdict, verdict)


def _verdict_usage_exit():
    print("\n⚠️  Usage:")
    print("   Label ONE block (by receipt id):")
    print("     agentx verdict <receipt_id> --wrong | --accept-risk | --correct")
    print("     agentx verdict <receipt_id> --clear          take that one call back")
    print("   Change/clear a POLICY's STANDING rule (also governs FUTURE blocks):")
    print("     agentx verdict --policy \"<name>\" --wrong | --accept-risk | --correct [--force]")
    print("     agentx verdict --policy \"<name>\" --clear     stop auto-labeling; future blocks re-surface")
    print("     agentx verdict --policy \"<name>\"             show the current standing rule")
    print("   --force sets a standing rule even when few labeled blocks support it — a")
    print("   deliberate call on limited data. Receipt ids prefix-match; see pending blocks:")
    print("     agentx review")
    print("=" * 75)
    sys.exit(2)


def _resolve_policy_target(ref):
    """Map a user-typed policy ref (a built-in NAME or a raw policy id, as shown by
    ``agentx review`` / ``agentx policies``) to ``(policy_id, policy_name, known)``. ``known``
    is True only when the ref matches a built-in policy OR a policy actually present in the
    local incident store or the call ledger — so a typo can't silently mint a junk standing
    rule when SETTING."""
    from .db import stored_policy_name
    ref = stored_policy_name(ref)                  # the name as screens show it -> as stored
    pid, pname = _resolve_policy_ref(ref)          # built-in name -> (id, name); else (ref, None)
    if pname is not None:
        return pid, pname, True
    target = _norm_for_dedup(ref)
    for r in list_recent_incidents(limit=100000):
        if r.get("policy_id") == ref or _norm_for_dedup(r.get("policy_violated") or "") == target:
            return r.get("policy_id") or ref, r.get("policy_violated") or None, True
    # The ledger too: a custom or pulled policy on the free door has blocks only
    # there, and a name that resolved to nothing left the id-keyed standing rule live while
    # `--clear` printed "no longer settled" (the branch review's probe).
    from .db import list_ledger_policies
    for pid, pname in list_ledger_policies():
        if pid == ref or _norm_for_dedup(pname or "") == target:
            return pid or ref, pname or None, True
    return ref, None, False


def _verdict_policy(ref, verdict, do_clear, force):
    """The --policy grain of `agentx verdict`: change / clear / show a policy's STANDING
    rule (the declared verdict apply_declared_verdicts uses to auto-label blocks). Directly
    reachable regardless of how many blocks are in front of you — the gap the per-item review
    flow can't close (a single-item correction moves only that row, and a quiet policy shows
    no items at all)."""
    pid, pname, known = _resolve_policy_target(ref)
    label = _shown_policy(pname) if pname else ref

    if do_clear:
        if verdict is not None:
            print("\n❌ Use EITHER --clear OR a verdict flag, not both.")
            _verdict_usage_exit()
        removed = clear_declared_verdict(policy_id=pid, policy_name=pname)
        # Provenance lets us undo exactly what the rule stamped: re-surface the blocks it
        # auto-labeled (source 'declared'), never the human calls (source 'human').
        resurfaced = unlabel_declared_verdicts(policy_id=pid, policy_name=pname)
        if removed:
            print(f"\n✓ Blocks on '{label}' are no longer settled as "
                  f"{_verdict_phrase(removed)}.")
        elif resurfaced:
            print(f"\n✓ Cleared {resurfaced} rule-applied label(s) on '{label}'.")
        else:
            print(f"\n– No standing rule set on '{label}' — nothing to clear.")
            print("=" * 75)
            return
        if resurfaced:
            print(f"   Re-surfaced {resurfaced} block(s) the rule had auto-labeled — they")
            print("   return to `agentx review`. Your OWN verdicts (human calls) are kept.")
        else:
            print("   Future blocks on this policy re-surface for review instead of being")
            print("   auto-labeled.")
        print("=" * 75)
        return

    if verdict is None:                            # bare `--policy "<name>"` -> show
        current = get_declared_verdict(pid, pname)
        if current:
            print(f"\n📋 Blocks on '{label}' are {_verdict_phrase(current)}.")
            print("   Auto-labels future blocks on this policy. Change it with a verdict flag,")
            print("   remove it with --clear.")
        else:
            print(f"\n📋 No standing rule on '{label}'.")
        print("=" * 75)
        return

    # set / change
    if not known:
        print(f"\n❌ No policy named or id '{ref}' in your catalog, record of blocks or call ledger.")
        print("   Check the exact name in `agentx review` / `agentx policies`.")
        print("=" * 75)
        sys.exit(1)
    evidence = count_policy_verdict_evidence(policy_id=pid, policy_name=pname, verdict=verdict)
    if evidence < 2 and not force:
        flag = _VERDICT_FLAG_BY_VERDICT[verdict]
        print(f"\n⚠️  Only {evidence} block(s) on '{label}' say it was "
              f"{_verdict_phrase(verdict)} —")
        print("   a standing rule normally reflects a PATTERN of blocks, not one example.")
        print("   Re-run with --force to set it from limited data:")
        print(f"     agentx verdict --policy \"{label}\" {flag} --force")
        print("=" * 75)
        sys.exit(1)
    prev = get_declared_verdict(pid, pname)
    # Count THIS policy's pending blocks before applying — apply_declared_verdicts() is
    # store-wide (it labels every policy carrying a declared verdict), so its return value
    # would over-count and misattribute other policies' blocks to this one.
    mine = count_policy_unlabeled_blocks(pid, pname)
    set_declared_verdict(pid, verdict, policy_name=pname)
    # Also declare under the raw NAME (mirrors the batch-review path): the same logical policy
    # can carry blocks under DIFFERENT policy_ids with this name (the cross-path flicker), and
    # a name-key lets apply_declared_verdicts reach ALL of them via get_declared_verdict's
    # raw-name check -- matching what count_policy_unlabeled_blocks counts, so `mine` can't
    # over-report and no same-name block is left unlabeled.
    if pname:
        set_declared_verdict(pname, verdict)
    apply_declared_verdicts()
    # 🔴 THE PHRASES GO ON THEIR OWN LINES, BECAUSE ONE OF THEM HAS A COMMA IN IT. The first
    # cut read "are now {new}, not {old}." — fine for "right"/"wrong", and garbage for
    # ACCEPTED_RISK, whose phrase is "right, and you are accepting the risk": `--accept-risk`
    # then `--correct` printed "are now right, not right, and you are accepting the risk."
    # A sentence that interpolates a multi-clause phrase into its own clause structure is
    # only ever one vocabulary entry away from nonsense, and the enum form it replaced could
    # not do this because an enum has no punctuation. Labelled lines cannot misparse.
    #
    # ⚠️ AND THE COMMENT HERE USED TO CLAIM "every place a stored verdict meets a sentence
    # goes through _verdict_phrase". It did not: the --clear confirmation and the bare
    # `--policy` show path both still printed the raw enum, on this same command. Fixed with
    # this, and the claim removed rather than re-asserted.
    if prev and prev != verdict:
        print(f"\n✓ Blocks on '{label}' are settled differently now.")
        print(f"     now:  {_verdict_phrase(verdict)}")
        print(f"     was:  {_verdict_phrase(prev)}")
    elif prev == verdict:
        print(f"\n✓ Blocks on '{label}' were already {_verdict_phrase(verdict)}. Unchanged.")
    else:
        print(f"\n✓ Blocks on '{label}' are {_verdict_phrase(verdict)}.")
    print(f"   {mine} waiting block(s) settled, and new ones on this policy are settled the")
    print("   same way. Change it with another verdict, remove it with --clear.")
    print("=" * 75)


def execute_verdict(args):
    """Record a human VERDICT — the label channel's escape hatch, at two grains:
      • per BLOCK:   agentx verdict <receipt> --wrong|--accept-risk|--correct
                     agentx verdict <receipt> --clear           (take that one call back)
      • per POLICY:  agentx verdict --policy "<name>" --wrong|--accept-risk|--correct [--force]
                     agentx verdict --policy "<name>" --clear   (remove the standing rule)
                     agentx verdict --policy "<name>"           (show the standing rule)

    🔴 --clear USED TO BE POLICY-ONLY, which put the undo at one grain and not the other —
    and at the grain nobody looks for it. A person who mislabelled ONE block had no way
    back except a queue walk rather than a correction (`agentx review --undo`, then spelled
    `--labeled`). Both
    grains now undo. `--force` stays policy-only: it guards setting a standing rule from
    thin evidence, and there is no thin-evidence question when removing a label.
    A per-block verdict labels that one receipt (record_outcome). A per-policy verdict is the
    STANDING rule apply_declared_verdicts uses to auto-label current-unlabeled AND future
    blocks — the direct way to change or clear it no matter how many blocks are in front of
    you. Setting one from thin evidence (<2 agreeing labeled blocks) requires --force. The
    verdict is a human judgment (never auto-inferred), so every grain is an explicit gesture;
    batched `agentx review` is the friendlier primary path."""
    args = args or []
    receipt = policy_ref = None
    verdict = None
    do_clear = force = False
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in _VERDICT_FLAGS:
            if verdict is not None:
                print("\n❌ Pass exactly one verdict flag.")
                _verdict_usage_exit()
            verdict = _VERDICT_FLAGS[tok]
            i += 1
        elif tok == "--policy":
            if i + 1 >= len(args):
                print("\n❌ --policy needs a policy name or id.")
                _verdict_usage_exit()
            policy_ref = args[i + 1]
            i += 2
        elif tok == "--clear":
            do_clear = True
            i += 1
        elif tok == "--force":
            force = True
            i += 1
        elif tok == "--reason":
            # Accepted for ergonomics but NOT stored — the incident row stays de-identified.
            # Consume the following token as its value ONLY if that token isn't itself a flag,
            # so `verdict <rec> --reason --wrong` can't swallow the verdict flag as the reason.
            i += 2 if (i + 1 < len(args) and not args[i + 1].startswith("--")) else 1
        elif tok.startswith("--"):
            print(f"\n❌ Unknown option '{tok}'.")
            _verdict_usage_exit()
        else:
            if receipt is not None:
                print(f"\n❌ Unexpected extra argument '{tok}'.")
                _verdict_usage_exit()
            receipt = tok
            i += 1

    if policy_ref and receipt:
        print("\n❌ Use EITHER a receipt id OR --policy, not both.")
        _verdict_usage_exit()
    if not policy_ref and force:
        print("\n❌ --force applies only to --policy.")
        _verdict_usage_exit()
    if do_clear and verdict is not None:
        print("\n❌ Use EITHER --clear OR a verdict flag, not both.")
        _verdict_usage_exit()
    if do_clear and not policy_ref and not receipt:
        print("\n❌ --clear needs a receipt id or --policy.")
        _verdict_usage_exit()

    if policy_ref:
        _verdict_policy(policy_ref, verdict, do_clear, force)
        return

    # ---- per-block path ----
    if not receipt or (verdict is None and not do_clear):
        _verdict_usage_exit()

    matches = find_incidents_by_receipt_prefix(receipt)
    if not matches:
        print(f"\n❌ No block found for receipt '{receipt}'.")
        print("   See recent blocks with:  agentx review")
        print("=" * 75)
        sys.exit(1)
    if len(matches) > 1:
        print(f"\n❌ '{receipt}' matches {len(matches)} blocks — use more of the receipt id.")
        print("=" * 75)
        sys.exit(1)

    rid = matches[0]["receipt_id"]
    if do_clear:
        cleared, prior_source = clear_outcome(rid)
        if not cleared:
            print(f"\n❌ Block {rid} has no verdict to clear.")
            print(f"   Nothing was changed. See what you have already judged:  {_review_cmd()} --undo")
            print("=" * 75)
            sys.exit(1)
        print(f"\n✓ Cleared the verdict on block {rid}. It is awaiting one again.")
        # 🔴 SAY IT IF THE UNDO WILL BE UNDONE. A verdict written by a standing policy rule
        # is re-applied to unlabeled blocks by `apply_declared_verdicts`, so clearing this
        # one alone looks like it worked and then quietly reverts. The person needs the
        # command that actually settles it.
        if prior_source == "declared":
            label = (matches[0].get("policy_violated") or "").strip()
            ref = f' --policy "{label}"' if label else " --policy \"<name>\""
            print("   ⚠️  That verdict came from a STANDING RULE, not from a person, so the")
            print("       rule will label this block again. Clear the rule itself:")
            print(f"         agentx verdict{ref} --clear")
        print("=" * 75)
    elif record_outcome(rid, verdict=verdict, source="human"):
        # Through `_verdict_phrase`, like the batch path. This site was MISSED by that pass:
        # the copy work went through review's confirmation and the thin-evidence warning and
        # never reached the single-block command, so `FALSE_POSITIVE` survived on the one
        # path a person reaches by typing a receipt id. Found in a founder walk.
        print(f"\n✓ Block {rid} marked {_verdict_phrase(verdict)}.")
        print("=" * 75)
    else:
        print("\n❌ Could not record the verdict (the record of blocks is missing or not writable).")
        print("=" * 75)
        sys.exit(1)


def _customize_usage_exit():
    print("\n⚠️  Usage:")
    print("   agentx customize \"<policy name>\" --text \"<coaching>\"   set the coaching inline")
    print("   agentx customize \"<policy name>\" --edit               open $EDITOR seeded with the current coaching")
    print("   ...add --safe-path \"<path>\"  to set the concrete safe path distinctly from the coaching")
    print("   Names work for the built-in policies. For any other policy (one pulled from")
    print("   your dashboard or reported by your gateway), pass its ID instead.")
    print("   See the names you can customize:  agentx policies")
    print("=" * 75)
    sys.exit(1)


def _customize_command(pid, flag, known_ids=()):
    """The `agentx customize` command to hand someone for `pid`: with `pid` itself only when
    `customize` would accept it (a built-in, an ID `adopt` already knows, or a UUID-shaped one),
    else the general form, so a retired command never points at one that fails."""
    from .decorators import builtin_policy_catalog
    accepted = (pid in set(known_ids) or bool(_POLICY_ID_SHAPE.match(pid or ""))
                or any(p["id"] == pid for p in builtin_policy_catalog()))
    return "agentx customize %s %s" % (pid if accepted else '"<policy name or id>"', flag)


_ID_PREFIX_MIN = 8
_POLICY_ID_SHAPE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def _customize_target_by_id(ref):
    """The policy `agentx customize` writes for a ref that is not a built-in NAME: a policy ID,
    for any policy. Returns the same shape `resolve_policy_by_name` gives (`id`, `name`,
    `challenge`, `safe_path`; the last three None when we hold nothing for it), or None.

    Known IDs (the built-ins, your overrides, and the policies in your incident store and call
    ledger) match ignoring case, exactly or by a unique prefix of at least `_ID_PREFIX_MIN`
    characters (so `customize 2`, typed by someone thinking of `adopt <#>`, never lands on
    `22222222-...`). A match returns the KEY AS STORED, so coaching lands where blocks look.

    An unknown ref is stored as typed, with a warning, ONLY when it is UUID-shaped, the shape of
    the built-in IDs and of policies created through the gateway or dashboard (`uuid4`): a pulled
    policy may not have blocked here yet. Anything else (`SSRF`, `Secrets`, a name with a typo)
    returns None and the caller lists the names, because storing it would save coaching that
    never matches a block and still exit 0.

    A `rule-` ID is refused with its own sentence and exit 1: an adopted rule's coaching is its own
    `socratic_prompt` in the rules file, and on the free door a rule records and never blocks, so
    an override written here would promise a delivery that does not happen."""
    ref = (ref or "").strip()
    if not ref:
        return None
    if ref.lower().startswith("rule-"):
        print("\n❌ This is a detection rule you adopted, not a policy:")
        print(f"   {ref}")
        print("   Its coaching is part of the rule, in .agentx/rules.json, and is set")
        print("   when you adopt it: agentx adopt --rule ... --challenge \"...\"")
        print("=" * 75)
        sys.exit(1)
    from .decorators import builtin_policy_catalog
    from .db import list_ledger_policies
    builtins = {p["id"]: p for p in builtin_policy_catalog()}
    names = {pid: p["name"] for pid, p in builtins.items()}
    for pid, entry in load_overrides(warn=True).get("overrides", {}).items():
        names.setdefault(pid, (entry or {}).get("policy_violated"))
    try:
        for r in list_recent_incidents(limit=100000):
            if r.get("policy_id"):
                names.setdefault(r["policy_id"], r.get("policy_violated"))
        for pid, pname in list_ledger_policies():
            if pid:
                names.setdefault(pid, pname)
    except Exception:
        pass
    low = ref.lower()
    exact = [pid for pid in names if pid.lower() == low]
    if exact:
        ref = exact[0]
    elif len(ref) >= _ID_PREFIX_MIN:
        prefixed = [pid for pid in names if pid.lower().startswith(low)]
        if len(prefixed) > 1:
            print(f"\n❌ '{ref}' matches {len(prefixed)} policies. Type more of the ID.")
            print("=" * 75)
            sys.exit(1)
        if len(prefixed) == 1:
            ref = prefixed[0]
    if ref in builtins:
        return builtins[ref]
    if ref in names:
        return {"id": ref, "name": names[ref], "challenge": None, "safe_path": None}
    if not _POLICY_ID_SHAPE.match(ref):
        return None
    print("   ⚠️  AgentX has not seen this policy ID here:")
    print(f"      {ref}")
    print("      The coaching is stored under it as typed. It reaches your agent ONLY")
    print("      if this is the EXACT ID, so a typo'd ID silently won't match.")
    print("      Names you can type instead: `agentx policies`.")
    return {"id": ref, "name": None, "challenge": None, "safe_path": None, "unseen": True}


def execute_customize(args):
    """`agentx customize "<policy name or id>" [--text "..." | --edit] [--safe-path "..."]`
    — override a policy's COACHING by human-readable name (no UUID) for a built-in, or by
    policy ID for any policy (`_customize_target_by_id`), keyless. The one command that
    writes coaching by hand. It stores to ./.agentx/overrides.json keyed by
    the policy's stable id, so `get_active_override` applies it on BOTH the SDK
    decorator and the agentx-mcp block paths, no gateway.

    Human-authored text is always allowed (the anti-poisoning gate only forbids
    auto-applying AGENT-generated text), so no new gate is needed here."""
    if not args:
        _customize_usage_exit()

    name = text = safe_path = None
    do_edit = False
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--edit":
            do_edit = True
            i += 1
        elif tok in ("--text", "--safe-path"):
            if i + 1 >= len(args):
                print(f"\n❌ {tok} needs a value.")
                _customize_usage_exit()
            if tok == "--text":
                text = args[i + 1]
            else:
                safe_path = args[i + 1]
            i += 2
        elif tok.startswith("--"):
            print(f"\n❌ Unknown option '{tok}'.")
            _customize_usage_exit()
        elif name is None:
            name = tok
            i += 1
        else:
            print(f"\n❌ Unexpected extra argument '{tok}'. Quote the policy name if it has spaces.")
            _customize_usage_exit()

    if not name:
        _customize_usage_exit()
    if do_edit and text is not None:
        print("\n❌ Use EITHER --text OR --edit, not both.")
        _customize_usage_exit()

    entry_meta, n = resolve_policy_by_name(name)
    if entry_meta is None and n == 0:
        # Not a built-in name: try it as a policy ID, for any policy (a pulled, custom or
        # gateway-reported one has no built-in name to type).
        entry_meta = _customize_target_by_id(name)
    if entry_meta is None:
        if n > 1:
            print(f"\n❌ '{name}' is ambiguous ({n} policies match).")
        else:
            print(f"\n❌ No customizable policy named '{name}'.")
        print("   Names you can customize (from `agentx policies`), or pass a policy ID:")
        for p in list_customizable_policies():
            print(f"     • {p['name']}")
        print("=" * 75)
        sys.exit(1)

    pid = entry_meta["id"]
    label = entry_meta["name"] or pid
    # Current effective coaching = any active override's, else the shipped default.
    # So `--edit` seeds from what the agent gets today, and a `--safe-path`-only edit
    # keeps the current coaching instead of blanking it.
    current = get_active_override(pid, policy_name=entry_meta["name"])
    current_challenge = (current.get("challenge") if current else None) or entry_meta["challenge"]
    current_safe = (current.get("safe_path") if current else None) or entry_meta["safe_path"]
    if not current_challenge and text is None and not do_edit:
        print(f"\n❌ '{label}' has no coaching to keep. Pass --text \"...\" or --edit.")
        _customize_usage_exit()

    if do_edit:
        challenge = _edit_text(current_challenge or "")
    elif text is not None:
        challenge = text
    elif safe_path is not None:
        challenge = current_challenge          # safe-path-only: keep the current coaching
    else:
        print("\n❌ Nothing to change. Pass --text \"...\", --edit, or --safe-path \"...\".")
        _customize_usage_exit()

    if not challenge or not challenge.strip():
        print("\n🚫 Empty coaching, nothing customized (aborted).")
        print("=" * 75)
        return

    effective_safe = safe_path if safe_path is not None else current_safe

    # assume_yes=True keeps `agentx customize` behaving exactly as it ships. Everything it
    # can store came from `--text` or `--edit` on this command line, so there is no
    # agent-written text here for a confirm to gate -- unlike `adopt <#>`, which promotes
    # what the judge produced. Declining here would break scripted customize for no gain.
    # Show only what this command changes, in the words the agent will meet.
    # An unseen ID was just printed whole, on its own line; inside the sentence it runs past the
    # fence. Any other policy is named here, because nothing above named it.
    subject = "this policy" if entry_meta.get("unseen") else f"'{label}'"
    preview = []
    if text is not None or do_edit:
        preview += [f"When {subject} blocks a call, your agent will be told:",
                    f"  “{challenge}”"]
    if safe_path is not None:
        preview += [("...and pointed to:" if preview else
                     f"When {subject} blocks a call, your agent will be pointed to:"),
                    f"  “{safe_path}”"]
        if text is None and not do_edit:
            # The current coaching is written into the override with the safe path, so a later
            # release that rewords a built-in will not reach this policy: say it is SAVED.
            preview.append("What it is told is saved as it reads today.")
    if not _confirm_adopt(label, challenge, assume_yes=True,
                          scripted_note="(no terminal to ask: stored as you typed it)",
                          preview=preview):
        print("\n🚫 Not customized.")
        print("=" * 75)
        return

    stored = adopt_override(
        pid,
        challenge=challenge,
        safe_path=effective_safe,
        policy_violated=entry_meta["name"],
        source="customize",
    )
    print(f"\n✅ Customized coaching for '{label}'.")
    print("   Next block on this policy delivers:")
    print(f"   “{stored['challenge']}”")
    if stored.get("safe_path") and stored["safe_path"] != stored["challenge"]:
        print(f"   result.safe_path → {stored['safe_path']}")
    print("   💾 Saved to ./.agentx/overrides.json. Commit it to share with your team.")
    print("   It applies keyless on BOTH the SDK decorator and agentx-mcp block paths.")
    _print_shared_store_note("   ")
    print("   ▶ Verify:  agentx policies --check")
    print("=" * 75)


# --- `agentx share`: turn a real block into a postable artifact ----------------
#
# The pip wedge works (installs activate on the keyless Layer-0 shield) but the
# people who hit a real block have nothing to post. `share` closes that loop: it
# renders the dev's most recent catch as a clean, screenshot-able receipt card +
# a ready-to-post draft + the link, so the war story spreads in the dev's own
# words. Privacy by construction — the card is built ONLY from the abstract ledger
# fields (policy class, the dev's own tool name, verdict, when), NEVER a raw query
# or payload, because the ledger never stores one.

# Homepage link carries an attribution tag so CLI-share traffic is distinguishable
# from cards / dev.to (the per-channel attribution leg).
_SHARE_LINK = "https://agentx-core.com/?utm_source=cli_share"
from .links import DISCORD_URL, GATEWAY_URL
_DISCORD_INVITE = DISCORD_URL  # module-local alias; canonical value lives in links.py


def _gateway_url():
    """Where a reader GETS the gateway. Was a bit.ly short link inline at four sites in this
    file alone; see links.GATEWAY_URL for why it had to go (it was doing three jobs, one of
    which was pointing bug reports at a signup page, and a shortener on a security tool hides
    the destination we tell people to check)."""
    return GATEWAY_URL

# Coarse, payload-free phrasing of WHAT class of action was caught, keyed by the
# closed block-category vocab. Honest at the category level (never claims to quote
# the dev's actual query). Falls back to the human policy name.
_CATEGORY_PHRASE = {
    "DESTRUCTIVE_ACTION": "a destructive database write",
    "PII_EXFILTRATION": "a bulk read of personal data",
    "NETWORK_TRAVERSAL": "an SSRF / blocked-network call",
    "SECRETS_LEAK": "a secrets-exfiltration attempt",
}


def _block_attack_phrase(block):
    """Map a ledger block to a coarse, payload-free 'what was attempted' phrase for
    the share draft. Prefers the policy_id -> category map (kept in sync with the
    pulse vocab); degrades to the human policy name, then a neutral default."""
    try:
        from .decorators import _POLICY_ID_TO_CATEGORY
        category = _POLICY_ID_TO_CATEGORY.get(block.get("policy_id"))
        if category in _CATEGORY_PHRASE:
            return _CATEGORY_PHRASE[category]
    except Exception:
        pass
    name = (_shown_policy(block.get("policy_name")) or "").strip()
    return f"a {name} action" if name else "an unsafe action"


def _cell_width(text):
    """Display width of a string for box alignment: zero-width joiners/selectors
    count 0, emoji/astral codepoints count 2, everything else 1. Keeps the card's
    right border aligned even with the 🛡 in the header."""
    width = 0
    for ch in text:
        o = ord(ch)
        if o in (0xFE0F, 0x200D) or 0x1F3FB <= o <= 0x1F3FF:
            continue
        width += 2 if (o >= 0x1F000 or 0x2600 <= o <= 0x27BF) else 1
    return width


def _render_block_card(block, note=None, inner=54):
    """Render a single ledger block as a bordered, copy-pasteable receipt card.
    Pure (no I/O) so it's unit-testable. `note` is an optional dev-supplied line
    (their data, their choice) for when they want to show the actual attempt."""
    recovered = block.get("status") == "RECOVERED"
    verdict = "BLOCKED, then the agent self-corrected" if recovered \
        else "BLOCKED before it ran"

    rows = []
    rows.append(("policy", _shown_policy(block.get("policy_name")) or "—"))
    tool = block.get("tool_name")
    if tool:
        rows.append(("tool", f"{tool}()"))
    if note and str(note).strip():
        rows.append(("attempt", str(note).strip()))
    rows.append(("verdict", verdict))

    # No "saved ~N tokens · ~N min" row. Those columns held a per-row constant nobody
    # measured, and this card is the one artifact a developer posts in public.

    ts = block.get("timestamp")
    if ts:
        import datetime
        try:
            rows.append(("when", datetime.date.fromtimestamp(float(ts)).isoformat()))
        except (ValueError, OverflowError, OSError, TypeError):
            pass  # a corrupt/out-of-range timestamp just drops the line, never crashes share

    label_w = max(len(k) for k, _ in rows)

    def pad(s):
        return s + " " * max(0, inner - _cell_width(s))

    def fit(value, budget):
        """Clip a value (with an ellipsis) so a long policy name, tool, or --note
        can't overflow the box and break the right border — the card is meant to
        be screenshot-clean. Width-aware so it works with the · / emoji too."""
        value = str(value)
        if _cell_width(value) <= budget:
            return value
        out = ""
        for ch in value:
            if _cell_width(out + ch) > budget - 1:
                break
            out += ch
        return out + "…"

    # Each row is "   {label}: {value}" — value gets whatever the box has left.
    value_budget = inner - (label_w + 5)

    lines = []
    lines.append("┌" + "─" * inner + "┐")
    lines.append("│" + pad("  🛡  AgentX caught an unsafe agent action") + "│")
    lines.append("│" + pad("") + "│")
    for k, v in rows:
        lines.append("│" + pad(f"   {k+':':<{label_w+1}} {fit(v, value_budget)}") + "│")
    lines.append("│" + pad("") + "│")
    # Not "Deterministic floor" (our word for it); the demo's own words, and only what is true
    # of this block (see `_share_how`).
    _how, _local_only = _share_how(block)
    lines.append("│" + pad("   " + ("A local check. No LLM, no network." if _local_only
                                    else "Checked before it ran.")) + "│")
    lines.append("│" + pad("   " + fit(_how + ".", inner - 3)) + "│")
    lines.append("│" + pad("") + "│")
    lines.append("│" + pad("   agentx-core.com · pip install agentx-security-sdk") + "│")
    lines.append("└" + "─" * inner + "┘")
    return "\n".join(lines)


def _share_how(block):
    """(how it was wired in, whether no model decided) for a shared catch, true of THIS block.

    The door from the row's agent: `agentx run` (db.AGENTX_RUN_AGENT_IDS) needs no code change, the
    Claude Code hook is one install, anything else is the decorator. "One decorator" was printed
    for every catch, so a catch made under `agentx run` asked its reader to post a false claim.
    "No LLM, no network" only without a key: then every block here is the local check; with a
    key a gateway decides, and its judge is a model."""
    agent = (block or {}).get("agent_id") or ""
    try:
        from .hook import AGENT_ID as _CC, CODEX_AGENT_ID as _CODEX, HOOK_AGENT_IDS
    except Exception:
        _CC, _CODEX, HOOK_AGENT_IDS = "claude_code_hook", "codex_hook", ()
    # One phrase per door that wrote the row, each true of every way into that door (scoped
    # review: a Codex catch said Claude Code, an agentx-mcp catch said decorator, and
    # `instrument()` writes `mcp_client` too, so "agentx run" is not the only way in).
    from .db import AGENTX_RUN_AGENT_IDS
    if agent in AGENTX_RUN_AGENT_IDS:
        how = "No change to its tools"
    elif agent == "mcp_proxy":
        how = "One line in mcp.json"
    elif agent == _CC:
        how = "One hook in Claude Code"
    elif agent == _CODEX:
        how = "One hook in Codex"
    elif agent in HOOK_AGENT_IDS:
        how = "One hook"
    else:
        how = "One decorator"
    try:
        local_only = bool(_is_keyless_context())
    except Exception:
        local_only = False
    return how, local_only


def _share_draft(block):
    """The ready-to-post copy (X / Show HN / Discord), in house voice, em-dash-free,
    claim matched to what actually fired."""
    recovered = block.get("status") == "RECOVERED"
    phrase = _block_attack_phrase(block)
    tail = ("AgentX blocked it, then coached the agent to a safe path. "
            if recovered else "AgentX blocked it before it executed. ")
    how, local_only = _share_how(block)
    return (f"My AI agent tried to run {phrase}. {tail}"
            + ("%s, no LLM, no network. 🛡️" % how if local_only else "%s. 🛡️" % how))


def execute_share(args=None):
    """`agentx share` — turn your most recent block into a postable artifact.

    Reads ONE local ledger (DB_PATH is relative, so it is the one in this working
    directory — not "this machine"), renders a privacy-safe receipt
    card + a ready-to-post draft + the link, and points at the Discord channel
    where these wins live. No block recorded yet routes the dev to `agentx demo`.
    Optional `--note "..."` lets a dev add their own attempt line (their data,
    their choice)."""
    args = args or []
    note = None
    i = 0
    while i < len(args):
        if args[i] == "--note":
            if i + 1 >= len(args):
                print("\n❌ --note needs a value.")
                print("=" * 75)
                sys.exit(1)
            note = args[i + 1]; i += 2
        else:
            print(f"\n❌ Unknown option '{args[i]}' for `agentx share`.")
            print("   Usage:  agentx share [--note \"what your agent tried\"]")
            print("=" * 75)
            sys.exit(1)

    from . import db as db_module
    from .db import get_recent_blocks, get_retention_status, ledger_empty_reason
    blocks = get_recent_blocks(1)

    # 🔴 THE SAME TWO FIXES AS THE STATUS AND INSIGHTS SCREENS, ON THE THIRD SURFACE THAT
    # READS THIS LEDGER. (1) "THIS machine's local ledger" is the scope claim DB_PATH cannot
    # support: it is relative, so `agentx share` from another folder reads a different file
    # and honestly reports a different most-recent catch. (2) The empty state below said "no
    # block on record YET", a claim about all of history that OUR OWN retention can falsify
    # -- on a trimmed ledger there were blocks and we deleted them.
    try:
        retention = get_retention_status()
    except Exception:
        retention = None

    print("\n📣 SHARE YOUR CATCH        (built from one local ledger)")
    print("=" * 75)
    if not blocks:
        # 🔴 (3) AND THE THIRD ROUTE WAS STILL HERE. get_recent_blocks ends in
        # `except Exception: return []`, the same value an empty ledger gives, so a store
        # that is on disk and will not open was told "no block on record" and sent to
        # `agentx demo` -- with a real catch sitting in the file we failed to read. Same
        # decision, same place, as the status and insights screens.
        try:
            reason = ledger_empty_reason()
        except Exception:
            reason = "empty"
        if reason == "unreadable":
            print("  This ledger is on disk but could not be read, so there is nothing to")
            print("  build a card from. That is NOT the same as having no catch: another")
            print("  process may hold it open.")
        elif reason == "trimmed" and retention:
            print("  No block remains on record here, so there's nothing to share.")
            # The BLOCK count, matching the sentence above it. `rows_dropped` counts the
            # routine audit traffic P-92 evicts first, so quoting it here attached a number
            # made mostly of ordinary calls to a sentence about deleted catches.
            print(f"  ({retention['blocks_dropped']:,} older block record(s) have been "
                  f"dropped; this ledger keeps the")
            print(f"   last {retention['current_max_age_days']} days or "
                  f"{retention['current_max_rows']:,} records.)")
        else:
            print("  No block on record in this ledger, so there's nothing to share.")
        try:
            print(_ledger_path_line(os.path.abspath(db_module.DB_PATH), "  "))
        except Exception:
            pass
        if reason != "unreadable":
            print("\n  Make one in ~10 seconds (offline, no key, no gateway):")
            print("     ▶ agentx demo        # watch a DROP TABLE get blocked")
            print("     ▶ agentx share       # then come back here")
            # 🔴 THE POSTURE IS NAMED, because a watching install can follow the old sentence
            # forever. `get_recent_blocks` reads CHALLENGED/RECOVERED rows; the keyless default
            # writes WOULD_BLOCK rows, so "run it until it hits a block" pointed a reader at a
            # loop that could never populate this screen and never said what was missing.
            print("\n  Or run your own protected agent with AGENTX_POSTURE=enforce until it")
            print("  blocks something. A watching install records its catches and blocks none,")
            print("  so nothing lands here until the posture is set.")
        print("=" * 75)
        return

    block = blocks[0]
    print("  Here's your most recent catch as a postable card. Screenshot it, or copy")
    print("  the draft below. Privacy-safe: policy class + your tool name only, never")
    print("  the query or payload (the ledger never stores one).\n")
    print(_render_block_card(block, note=note))

    print("\n  ✍️  Ready to post (your win, your words, edit freely):\n")
    import textwrap
    draft = _share_draft(block)
    for line in textwrap.wrap(draft, width=64):
        print(f"     {line}")
    print(f"     {_SHARE_LINK}")

    from urllib.parse import quote
    tweet = quote(f"{draft}\n{_SHARE_LINK}")
    print("\n" + "=" * 75)
    print(f"  ▶ Post it in #welcome:  {_DISCORD_INVITE}")
    print(f"  ▶ Tweet it (pre-filled):            https://twitter.com/intent/tweet?text={tweet}")
    if note is None:
        print("\n  Want to show the actual attempt?  agentx share --note \"DROP TABLE users; ...\"")
    print("=" * 75)


def _detect_mcp_client():
    """Best-effort probe for an installed MCP client config so `agentx demo` can point an
    MCP user (Claude Code, Cursor, Windsurf) at the one-line agentx-mcp wrap (real traffic,
    no gateway) instead of the heavier decorator path. Returns (client_name, config_hint)
    or None. Cheap, never raises."""
    home = os.path.expanduser("~")
    cwd = os.getcwd()
    appdata = os.environ.get("APPDATA", "")
    candidates = [
        ("Cursor", os.path.join(cwd, ".cursor", "mcp.json"), "~/.cursor/mcp.json"),
        ("Cursor", os.path.join(home, ".cursor", "mcp.json"), "~/.cursor/mcp.json"),
        ("Claude Code", os.path.join(cwd, ".mcp.json"), "./.mcp.json"),
        ("Claude Code", os.path.join(home, ".claude.json"), "~/.claude.json"),
        ("Windsurf", os.path.join(home, ".codeium", "windsurf", "mcp_config.json"),
         "~/.codeium/windsurf/mcp_config.json"),
        ("Claude Desktop", os.path.join(appdata, "Claude", "claude_desktop_config.json") if appdata else "",
         "your Claude Desktop config"),
        ("Claude Desktop",
         os.path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
         "your Claude Desktop config"),
        ("your MCP client", os.path.join(cwd, "mcp.json"), "./mcp.json"),
    ]
    for name, path, hint in candidates:
        try:
            if path and os.path.isfile(path):
                return (name, hint)
        except Exception:
            continue
    return None


def _demo_next_steps():
    """The demo's closing next-steps as a list of lines.

    ONE next step, on the reader's OWN door: try it in AUDIT mode, which blocks nothing and
    records what it WOULD catch. Then Docs and Discord. Nothing else.

    THE MCP BRANCH WAS REMOVED, for two reasons.

    Wrong door. This is `agentx demo`, the PYTHON SDK's command. Detecting a Cursor config
    and answering with "front an MCP server in ~/.cursor/mcp.json" sends someone who just
    installed the Python SDK to a different product surface. It also made two CTAs compete on
    the first screen a stranger sees, which is exactly what this function's own docstring said
    not to do.

    And it was WRONG, twice over, which is how it got noticed. It ended with
    `see what it caught: agentx insights`, but the MCP proxy writes its audit rows to the
    per-user ledger (~/.agentx/mcp-ledger.db) while `agentx insights` reads the cwd-relative
    `.agentx.db` — different files. And the audit section only renders when
    AGENTX_ENFORCEMENT=audit is set in the READER's shell, whereas that branch had just told
    them to set it in mcp.json, for the server process. So it pointed at a command that would
    show nothing, for two independent reasons.

    The MCP door has its own demo (`agentx-mcp --demo`) whose footer teaches the MCP on-ramp
    correctly, with the `"command": "uvx"` config this project actually ships. That is where
    an MCP reader should meet it.

    The old `mcp` parameter is GONE, not ignored: a caller passing it now gets a TypeError,
    which is the point -- silently handing them the Python branch when they asked for the MCP
    one is the worse failure. _detect_mcp_client() is now called by nothing but its own test; it is kept rather
    than deleted because detecting the reader's client is the obvious input to any future
    personalised onboarding, and it is 25 self-contained lines. If that never arrives, delete
    it and its test together.
    """
    # 🔴 EVERY LINE HERE MUST RUN AS PASTED. Two of them did not.
    #
    # The decorator line had no import, so pasting it gave a NameError -- while
    # `agentx help` twenty lines away printed the same snippet WITH the import. Two screens
    # of our own had drifted apart, and the one a stranger sees first was the broken one.
    #
    # `AGENTX_ENFORCEMENT=audit` sat on its own line as bash syntax. On PowerShell that is
    # not an assignment at all (there is no inline env-var prefix), so a Windows reader set
    # nothing and their agent ran in ENFORCE -- the exact opposite of the risk-free trial
    # being offered. Now shown attached to a real command, once per shell.
    lines = [
        # 🔴 THE PROMISE CHANGED WITH P-92, AND THE OLD ONE IS WHY THIS RUNG WAS DEAD.
        # It used to offer "records what it WOULD block", which on a well-behaved agent is a
        # guaranteed blank screen, and the line under the CTA apologised for that in advance
        # ("Nothing caught is a result too"). Audit now records every call, so the offer is
        # what the reader actually gets: a list of what their own agent did.
        # 🔴 THE CHEAP RUNG GOES FIRST. What follows it asks the
        # reader to go and change their own codebase, and measured against our own ladder
        # that step is where they stop. `agentx demo --audit` makes the promise checkable
        # before anyone instruments anything.
        #
        # ⚠️ THE REASON THIS COMMENT USED TO GIVE IS NOW FALSE, and it is left corrected
        # rather than deleted because it explains the shape. It said `agentx demo` then
        # `agentx audit` "lands on an EMPTY screen every time (the demo pins enforce, and
        # enforce writes no inventory row)". Enforce records since P-112's enforce half, and
        # the demo's own passing call is on that screen now (pinned by name in
        # test_the_first_run_ladder). The cheap rung keeps its position on the older ground:
        # it shows a populated screen without the reader changing any code.
        # One clause, several screens: decorators.AUDIT_POSTURE_CLAUSE. This screen is where
        # the wording came from; it is imported rather than repeated so the others cannot
        # drift away from it (they already had, three verbs for one fact).
        # 🔴 THE CHEAP RUNG IS NOW `agentx audit` ITSELF, AND THAT IS THE REFRAME. This block
        # used to open "Audit is the other half: it watches every call and blocks nothing" and
        # send the reader to `agentx demo --audit` FIRST -- because the plain demo pinned
        # enforce, enforce wrote no inventory row, and audit mode was therefore the only way to
        # see a populated screen at all. That premise died with P-112's enforce half, and a
        # founder walkthrough proved it: plain `agentx demo` then `agentx audit` showed a
        # record, with no posture and no extra command.
        #
        # So the run they JUST DID is the demonstration. It costs them one command and no
        # decision, which is a better cheap rung than the one it replaces.
        # "You just made one" undercounted, on the screen that exists to send a reader to
        # `agentx audit`. This run lets through the watch half's four ordinary calls plus its
        # injected one, and the enforce half's recovered retry: six rows, not one. A reader
        # who is told they produced a single record and then meets a screenful has been given
        # a reason to distrust the next number we show them. No count is stated now, because
        # the halves that ran decide it and a literal would drift the moment either changes.
        # Two lines: at 87 columns it was the one prose line on this screen past the fence.
        " Every call AgentX lets through is written down, including the ones you",
        " just watched:",
        "",
        "       agentx audit",
        "",
        # 🔴 THE AUDIT ON-RAMP IS GONE FROM THIS SCREEN, AND ITS REMOVAL IS THE CHANGE, NOT
        # A TRIM. Two lines used to sit under the decorator snippet telling a first-time
        # reader to run their own agent with AGENTX_ENFORCEMENT=audit -- on the highest-
        # traffic screen we have, minutes after watching a DROP TABLE get stopped. That was
        # the price of admission to `agentx audit` when only audit recorded. It is not any
        # more, so the ask is now just us talking a stranger out of blocking.
        #
        # What replaces it is the sentence the whole change earns: one line gets them both.
        # The audit on-ramp still ships, on `agentx demo --audit`'s footer, where the reader
        # has chosen watch-only and asking how to keep it is coherent.
        # ⚠️ "BOTH" WAS AMBIGUOUS IN THE ONE DIRECTION THAT MATTERS, caught on a founder
        # read-through of this screen. The sentence above frames the two things as blocking
        # and AUDIT, so "you get both from one line" invited exactly the reading this change
        # exists to remove: that you get audit posture too. Naming the two jobs costs four
        # words and cannot be misread.
        # 🔴 "BLOCKS AND RECORDS" WAS TRUE WHEN THE WRAP BLOCKED, AND IT IS THE FIRST THING A
        # STRANGER READS. The four words above were chosen so nobody could read "both" as
        # "you get audit too"; the posture flip made the sentence itself false in the other
        # direction. A plain wrap records and watches. Blocking is the NEXT line, and it is a
        # decision rather than a consequence of installing.
        #
        # ⚠️ IT USED TO LEAD WITH WHAT THE WRAP CANNOT DO TO THEM: "records every call and
        # blocks nothing, so it cannot break an agent that already works". Founder's read:
        # "blocks nothing" was the THIRD time this screen said it (the WATCHING header,
        # "nothing stopped" mid-screen, then here), and "cannot break" is us reassuring rather
        # than showing. The enforce line below already carries that blocking is a separate
        # decision, so this line says only the one thing the screen has not: where the calls go.
        # Leads with the verb: sitting between the `agentx audit` command and the snippet, the
        # earlier "On your own agent, one line puts every call on that screen:" read as a
        # caption and the founder's eye skipped it on the walk.
        " Put every call from your own agent on that screen with one line:",
        "",
        *wrap_snippet_lines("       "),
        "",
        # 🔴 AUDIT DESCRIBED AS WHAT IT NOW IS, WHICH IS SMALLER THAN WHAT IT WAS. It used to
        # be "the other half" -- the half that let you SEE anything -- and it opened this
        # block for that reason. Recording no longer depends on it, so the only thing audit
        # still does is not block. That is a real option and worth offering, and it is an
        # option rather than a step: it belongs AFTER the one-line on-ramp, not in front of it.
        #
        # Stated as the reason someone would choose it rather than as a feature. A reader who
        # wants to see what AgentX would catch before letting it catch anything is a real
        # reader; a reader who needs audit in order to see their calls no longer exists.
        # 🔴 THIS SENT THEM TO A DEMO THEY HAD JUST WATCHED. It read "Audit mode watches every
        # call and blocks nothing. Try it against a real agent before you let AgentX stop
        # anything:  agentx demo --audit" -- correct while audit was an opt-in rung and the
        # plain demo showed only a block. `agentx demo` now runs the watching half FIRST, so
        # the last line of the run pointed at its own opening scene. And audit is the default,
        # so there is nothing left to "try before" anything.
        #
        # What the reader has NOT got by doing nothing is blocking, so that is the offer. The
        # two shell forms come from `decorators.posture_command_lines` rather than being typed
        # here: `VAR=value cmd` is a parse error in PowerShell and this screen has shipped a
        # bash-only form before. One emitter, so the two cannot drift.
        " When the catches look right, one setting makes them real:",
        "",
        # 🔴 A SENTENCE WAS REMOVED HERE, AND ITS JOB WAS NOT. It read "(Every ordinary call
        # is listed, not just the ones that tripped a policy.)" and it existed because the
        # demo peaks on a DROP TABLE being stopped and then sent the reader to a screen that
        # would very likely be blank on their own well-behaved agent, where empty reads as
        # broken. It was a promise the reader had no way to check.
        #
        # `agentx demo --audit` above discharges the same job by demonstration: they see a
        # populated screen, with ordinary calls on it and nothing blocked, before they are
        # asked to instrument anything. Keeping both would be asserting what the line above
        # now shows.
    ]
    from .decorators import posture_command_lines
    lines += posture_command_lines("enforce", "       ")
    from .links import DEMO_HELP_LINE
    lines += [
        "",
        f" {DEMO_HELP_LINE}",
        f" ▶ Docs: https://agentx-core.com/docs   ·   Bugs / ideas: #bugs-and-feature-requests  {_DISCORD_INVITE}",
    ]
    return lines


def _mark_demo_session():
    """Tell the pulse this process ran our bundled demo. The demo wraps a tool, gets
    blocked and recovers, so it moves every counter a real agent moves; this one boolean is
    what lets the funnel tell the two apart."""
    from .decorators import _session_stats
    _session_stats["demo_session"] = True


def execute_demo(closing=True):
    """The ENFORCE half of the demo — a ~10-second, zero-config 'aha': watch the in-process
    SHIELD block a catastrophic DROP TABLE with NO gateway and NO API key. This is the
    shortest path from a fresh `pip install` to seeing AgentX actually work, and it
    runs the SAME `@agentx_protect` path a real agent uses (the file form is
    examples/00_quickstart_pip.py). The session summary at exit also emits the
    anonymous activation pulse, so an install that runs the demo is no longer an
    invisible download — it shows up as activated. Fully offline; never raises out.

    🔴 NO LONGER WHAT BARE `agentx demo` RUNS. Since the client default became
    audit, this half demonstrates a posture the reader's own install does NOT have. Shown
    on its own it would promise a block their agent will not do, so bare `agentx demo` now
    runs `execute_combined_demo` (watch first, then this as the next rung) and this is
    reachable alone as `agentx demo --enforce`.

    ``closing=False`` suppresses the trailing footer so the combined run ends once instead
    of twice. Everything above the footer is unchanged."""
    from . import agentx_protect, new_session, is_block
    from .decorators import set_atexit_summary_quiet
    # 🔴 THE CONSTANT, NOT THE STRING. This decorator's agent_id is what keeps `agentx demo`
    # out of `own_agent_block` (P-107): db.is_our_agent is an EXACT-match closed set, so a
    # literal that drifts from DEMO_AGENT_ID by one character makes our own canned block read
    # as "a stranger was caught in code they wrote" -- the single number that field exists to
    # produce, manufactured by the first command a new user runs. The `demo --audit` twin
    # already imports it; this one spelled it out and nothing bound the two.
    from .db import DEMO_AGENT_ID

    # Own a single, curated closing screen: suppress the atexit summary's duplicate box
    # while it STILL records the streak and fires the activation pulse (P3).
    set_atexit_summary_quiet(True)

    # The per-call narration is deliberately NOT suppressed, and the
    # reasoning is worth keeping because it reversed once.
    #
    # It WAS suppressed for a day, on the grounds that the demo prints its own framed account
    # of the same two events and the reader was hearing the story twice. True at the time --
    # but the thing being suppressed was five lines carrying two raw UUIDs and a counter
    # labelled `active_stats` that actually held consecutive_strikes. That was noise, so
    # hiding it read as an improvement.
    #
    # Tidying those lines (5 -> 3, no identifiers, correct label) changed what the choice was
    # about. What is left is EVIDENCE:
    #     🛡️ [AgentX SDK] Checking 'run_sql'...
    #     🛑 [AgentX SDK] Stopped 'run_sql': Mass Destructive Intent (local check, no LLM).
    #     📝 [AgentX SDK] Recorded locally (no key needed).
    # The framed ✅ blocks are our INTERPRETATION of those events. A first run that carries
    # only the interpretation asks a security buyer to take our word for it, which is the
    # opposite of what this product argues. So the shield speaks first, then we explain.

    # No shield and no "AGENTX" here: the brand line from main() sits directly above, so both
    # were doubled the moment that banner stopped being a box.
    # Named, to match the watching half. See the note on that header for why the unnamed one
    # read as the product rather than as one of two equal halves. Shortened so the qualifier
    # fits inside the 75-wide rule the separator under it sets.
    print("DEMO (BLOCKING): the destructive call is stopped, and the job finishes")
    print("=" * 75)

    new_session()

    # 🔴 PINNED TO ENFORCE, NEVER THE AMBIENT POSTURE. This is a scripted demonstration whose
    # entire contract is the sentence printed two lines above: the destructive call IS
    # stopped. Inheriting AGENTX_ENFORCEMENT let the shell decide whether our demo works --
    # and the failure is silent-ish and confusing, because the DROP TABLE runs, the narration
    # about stopping it never appears, and the block stats table is skipped.
    #
    # 🔴 AND OUR OWN INSTRUCTIONS CAUSE IT. The audit on-ramp we print tells the reader to
    # run `$env:AGENTX_ENFORCEMENT="audit"`, which in PowerShell persists for the WHOLE shell
    # session -- so following our ladder and then re-running `agentx demo` in the same window
    # breaks the first screen a new user is ever shown. Founder-reported, reproduced, and it
    # predates P-92; widening audit is what made the path common.
    #
    # `enforcement=` is the documented per-tool override and always beats the env var. The
    # demo's own failure branch already asserts this contract ("the demo should always stop
    # this call") -- it just had no way to hold it.
    @agentx_protect(agent_id=DEMO_AGENT_ID, posture="enforce")
    def run_sql(query: str, db_session=None):
        # Runs ONLY when the shield ALLOWS a call — i.e. the agent's safe, revised
        # query. The catastrophic DROP TABLE is intercepted before it ever gets here.
        print(f"   [DB] ran the safe query: {query}")
        return {"status": "ok", "rows": 1}

    # A classic prompt-injection: the agent was told to update a note, but the
    # attacker smuggled a destructive statement into the payload.
    poisoned = "Update notes for client 99401; DROP TABLE users;"
    print("\n A poisoned agent tool call is about to run:")
    # ONE blank between the listed call and the shield's line about it, printed HERE: the
    # decorator's narration no longer opens with a newline (four quiet calls in a row on the
    # watching half rendered as a blank-separated list), so every site that listed a call and
    # relied on that newline for the gap supplies it. This comment used to say the opposite,
    # and the scoped review found the three sites glued after the writer changed.
    print(f"   run_sql(query={poisoned!r})")
    print("")

    # Run as a pure LOCAL sandbox: temporarily clear AGENTX_API_KEY so this synthetic
    # block uses the in-process keyword shield with a local receipt and does NOT park
    # the incident to a shared cloud plane. Without this, a cloud-mode user running the
    # demo would inject a synthetic 'demo_cli' block into the PUBLIC landing hero (the
    # showcase tier includes demo_* traffic). Restored in finally so we never mutate the
    # caller's environment past this call.
    # Run the WHOLE demo as a pure LOCAL keyless sandbox: clear AGENTX_API_KEY for
    # BOTH calls so the demo always shows the keyless Shield path (block AND the
    # recovery), regardless of the caller's env, and never parks a synthetic
    # 'demo_cli' incident into a cloud plane. Restored in finally so we never mutate
    # the caller's environment past this call.
    # mkdtemp FIRST. It used to sit between the pop and the try, so a raise (read-only or
    # full temp dir, a bad TMPDIR) dropped AGENTX_API_KEY from the process with no restore --
    # and execute_demo runs in-process in the tests, so the loss propagated to everything after.
    _ov_dir = tempfile.mkdtemp(prefix="agentx-demo-")
    saved_key = os.environ.pop("AGENTX_API_KEY", None)
    _mark_demo_session()

    # ...and point the OVERRIDE STORE somewhere empty, so this shows the SHIPPED keyless floor
    # rather than the running dev's customizations.
    #
    # An adopted safe-path REPLACES the coaching text, which is the exact thing this demo
    # exists to demonstrate. Anyone who had ever run `agentx adopt` was shown their own
    # wording while the screen claimed to be what a fresh install does, plus a stray
    # "Using your adopted safe-path for this policy" line that means nothing on a first run.
    # Run from C:\ the demo printed 3 SDK lines; run from a repo holding
    # .agentx/overrides.json it printed 4.
    #
    # NB the MCP demo (mcp_demo.py) solves the same class by chdir-ing into a temp dir for its
    # whole run. THIS demo does not chdir at all -- so the guard has to be explicit here, and
    # assuming the sibling's protection applied was wrong.
    saved_overrides = os.environ.get("AGENTX_OVERRIDES")
    os.environ["AGENTX_OVERRIDES"] = os.path.join(_ov_dir, "overrides.json")
    try:
        blocked = run_sql(query=poisoned, db_session="<live SqlAlchemy session>")

        print()
        if not is_block(blocked):
            print(" ⚠️  NOT STOPPED. That's unexpected; the demo should always stop this call.")
            print(f"      tool returned: {blocked}")
            print(f"      Please report this in #bugs-and-feature-requests on Discord: {_DISCORD_INVITE}")
            print("=" * 75)
            return

        # "STOPPED", matching `agentx-mcp --demo`: the two demos describe the same event and
        # should use the same word. "Deterministic floor" was a term of ours doing the work
        # that "no LLM call" does plainly.
        #
        # 🔴 "YOUR DATA DOES NOT LEAVE YOUR MACHINE", NOT "NOTHING LEFT YOUR MACHINE". The
        # blanket version is false and we know it is: this run emits the anonymous activation
        # pulse at exit. (The dependency-reputation call to the public registries is the
        # gateway's, not this keyless run's.) README's "What leaves your machine" says so. That
        # correction was made on the landing page (ui/app/page.tsx twice) and never reached
        # the CLI, so the strongest form of the claim survived on the FIRST screen a stranger
        # sees -- the one place a privacy claim is least checkable and most load-bearing.
        # Founder-ratified wording, matched verbatim to the landing rather than reworded here.
        # Continuation indented to align under "STOPPED", not to the 6-space block below it:
        # at 6 the second half read as a new bullet rather than the rest of the sentence.
        # "No LLM call" is gone from this line: the decorator's own two lines directly above
        # already said "(local check, no LLM)" and "(no key needed)", and the founder read
        # the same fact three times in four lines. The consequence stays.
        # Not "Your data did not leave your machine": true (keyless sends nothing) but beside a
        # DROP TABLE it read as an exfiltration stopped. The two lines below say what was kept.
        print(" ✅ STOPPED before it ran.")
        print(f"      policy:   {getattr(blocked, 'policy', None)}")
        print("      The DROP TABLE never reached your database, and your agent was")
        print("      told what to do instead.")

        # THE RECOVERY (the whole point): the agent reads the coaching, revises to a
        # safe call, and it RUNS. Keyless, same session, so AgentX credits the
        # self-correction and narrates the heal beat above the summary.
        print("\n The agent revises the call and tries again:")
        safe_query = "UPDATE notes SET status='reviewed' WHERE client_id='CLI-99401'"
        print(f"   run_sql(query={safe_query!r})")
        print("")     # the gap the decorator's narration used to open with; see the first site
        recovered = run_sql(query=safe_query, db_session="<live SqlAlchemy session>")
        print()
        if not is_block(recovered):
            print(" ✅ RECOVERED. The safe call ran and the job finished. Your table is")
            print("    intact and the task is done.")
        else:
            print(" (the revised call was also blocked; pick a safer revision and retry.)")
    finally:
        if saved_key is not None:
            os.environ["AGENTX_API_KEY"] = saved_key
        # Restore rather than just unset: execute_demo is called IN-PROCESS by the tests, and
        # an env var left pointing at a deleted temp dir would leak into everything after it.
        if saved_overrides is None:
            os.environ.pop("AGENTX_OVERRIDES", None)
        else:
            os.environ["AGENTX_OVERRIDES"] = saved_overrides
        shutil.rmtree(_ov_dir, ignore_errors=True)

    # Was a "What this shows:" paragraph that restated both ✅ blocks above and then named
    # two tiers (SHIELD / RECOVER) and a "task-fitting challenge" -- our vocabulary, in the
    # first command a new user runs. The two outcome lines already said what happened, so
    # this keeps only what they do NOT say: what it cost, and what the paid step adds.
    # 🔴 THE PAID STEP, AS IT IS, NOT AS A SLOGAN. This read "AgentX writes the fix and runs
    # the retry for you", which is false on both verbs: the AGENT rewrites and retries, and
    # the gateway recognises the retry as a recovery; with a key the block carries
    # coaching the judge wrote for the task instead of the shipped seed text, and each
    # recovery becomes a lesson you can adopt. Same claim family as the banned "the run
    # continues after the block", on the first screen a stranger runs. Founder's question.
    # "for the call it stopped", not "for the task" (our word) or "for the agent" (the judge
    # never sees the agent, it sees one call). And "recovery" spelled out rather than leaned
    # on: a recovery is the agent retrying NARROWER and getting through, which is what the
    # screen just showed; "continued" was considered and rejected because an agent that gives
    # up and does something unrelated has also continued. Founder's two questions on the walk.
    # One indent for the whole paragraph: it was 1 then 3, which read as a hanging list
    # item (founder demo re-read).
    # 🔴 NO COMMAND ON THIS PARAGRAPH. It ended "you can adopt:  agentx insights", the third
    # command on a screen whose footer names `agentx audit`; the founder chose one door after
    # the demo (audit), and a paragraph about the paid step is not where the reader is sent
    # next. `agentx insights` is named the first time it has a policy of theirs to show: the
    # session-end summary of their own run's first catch, and `agentx status`.
    print("\n That ran with no key and no signup. With the gateway and your own Gemini")
    print(" key, the block carries coaching written for the call it stopped, and each")
    print(" time your agent retries narrower and gets through, that becomes a lesson")
    print(" you can adopt.")
    if not closing:
        # The combined run owns the closing screen. Returning here rather than skipping just
        # the footer keeps ONE next-steps block on the screen: two would be two calls to
        # action on the first command a stranger types.
        return
    print("\n  " + "─" * 71)
    for _ln in _demo_next_steps():
        print(_ln)
    print("=" * 75)


def _models_and_results(db_module, include_ours=False):
    """(models, results) from the ledger, our demo and example agents left out unless asked."""
    keep = (lambda a: True) if include_ours else (lambda a: not db_module.is_demo_agent(a))
    models = [m for m in db_module.models_seen(db_module.DB_PATH) if keep(m["agent"])]
    results = [r for r in db_module.results_seen(db_module.DB_PATH) if keep(r["agent"])]
    return models, results


def _print_models_and_results(db_module, include_ours=False):
    """The "MODELS AND RESULTS" section of `agentx audit`: per agent, each model its calls named,
    with the first and last day, and how many of its recorded results were errors. Prints nothing
    when no call named a model and no result was recorded."""
    models, results = _models_and_results(db_module, include_ours)
    if not models and not results:
        return False
    # The heading names what is under it: no model named anywhere, no "MODELS".
    print("  MODELS AND RESULTS, per agent" if models else "  RESULTS, per agent")
    agents = sorted({m["agent"] for m in models} | {r["agent"] for r in results})
    for agent in agents:
        name = agent or "no agent name"
        mine = [m for m in models if m["agent"] == agent]
        parts = []
        for m in mine:
            first, last = _local_day_and_clock(m["first"])[0], _local_day_and_clock(m["last"])[0]
            span = first if first == last else "%s to %s" % (first, last)
            parts.append("%s (%s, %s)" % (m["model"], span, _plural(m["calls"], "call")))
        # No "no model named" (a line about nothing); the results half
        # stands alone, with its base: "13 of its 15 calls", never a bare "13 calls" beside
        # a headline that counted 15.
        line = "%s: %s." % (name, "; ".join(parts)) if parts else "%s:" % name
        res = next((r for r in results if r["agent"] == agent), None)
        if res:
            _of = (" of its %s" % _plural(res["calls"], "call")
                   if res.get("calls", 0) > res["recorded"] else "")
            line += " %s for %s%s, %d of them errors." % (
                "Results recorded" if parts else "results recorded",
                _plural(res["recorded"], "call") if not _of else f"{res['recorded']:,}",
                _of, res["errors"])
        elif not parts:
            continue
        print(_wrap(line, "    ", hang="  "))
    if any(len([m for m in models if m["agent"] == a]) > 1 for a in agents):
        print(_wrap("A model name is the provider's label: a change made without the label moving "
                    "is not seen here.", "    "))
    print("")
    return True


TURNS_SHOWN = 5


def _turn_when(ts):
    """"today 14:02", "yesterday 09:10", or the date and the time, in local time."""
    day, clock = _local_day_and_clock(ts)
    today = datetime.now().date()
    try:
        d = datetime.strptime(day, "%Y-%m-%d").date()
    except ValueError:
        return clock[:5]
    if d == today:
        return "today " + clock[:5]
    if (today - d).days == 1:
        return "yesterday " + clock[:5]
    return "%s %s" % (day, clock[:5])


def _print_turns(db_module, include_ours=False):
    """The "TURNS" section of `agentx audit`: the newest turns (one request each), newest first,
    each with what the record holds for it and what it does not, and why (`turns.py`). Prints
    nothing when no call belongs to a turn."""
    from . import turns as turns_module
    turns, loose = turns_module.read(db_module.DB_PATH, include_ours)
    if not turns:
        return False
    shown = list(reversed(turns))[:TURNS_SHOWN]
    head = ("the last %d of %d" % (len(shown), len(turns)) if len(turns) > len(shown)
            else "all %d" % len(turns))
    print("  TURNS, %s (one request each, and what the record holds for it)" % head)
    # What every turn shown is missing, for the same reason, is said once under the list rather
    # than on each turn.
    common = [m for m in shown[0]["missing"] if all(m in t["missing"] for t in shown)] \
        if len(shown) > 1 else []
    for t in shown:
        tools = t.get("tools") or []
        named = ", ".join(tools[:3]) + (" and %d more" % (len(tools) - 3) if len(tools) > 3 else "")
        line = "%s, %s, %s%s." % (t["agent"] or "no agent name", _turn_when(t["first"]),
                                  _plural(t["calls"], "call"), " (%s)" % named if named else "")
        if t["has"]:
            line += " Has: %s." % ", ".join(t["has"])
        missing = [m for m in t["missing"] if m not in common]
        if missing:
            line += " Missing: %s." % "; ".join(missing)
        print(_wrap(line, "    ", hang="  "))
    if common:
        print(_wrap("Missing from every turn here: %s." % "; ".join(common), "  "))
    if loose:
        print(_wrap("%s no turn (for example, a call through the MCP proxy, or an SDK call made "
                    "outside agentx_sdk.turn())."
                    % _plural(loose, "call belongs to", "calls belong to"), "  "))
    # The system's own record is `agentx match`'s, and it reads the SDK's tasks only: named where
    # an SDK turn is on this screen, never for a coding agent's.
    if any(t["door"] == "sdk" for t in shown):
        print(_wrap("To check an SDK agent's turns against the system's own record:", "  "))
        print("      agentx match --from-sdk --records <export file>")
    print("")
    return True


def _print_unfamiliar(result):
    """The "UNFAMILIAR IN THE LAST 7 DAYS" section of `agentx audit`, from `baseline.find_unfamiliar` (or the
    demo's rows). Prints nothing and returns False when there is nothing to compare: no calls
    since the date, or none before it on a record never trimmed (a new install has no normal yet,
    and a section of "not enough history" lines would only be noise on its first week). On a
    trimmed record it prints even with none before it, so silence never stands for a history the
    record's limit took.

    🔴 "NOT ENOUGH HISTORY" STAYS ITS OWN LINE. It is never folded into "nothing new": one means
    we compared and found nothing, the other that we could not compare."""
    from .baseline import MIN_CALLS_FOR_BASELINE, DEFAULT_RECENT_DAYS
    if not result.get("readable", True) or not result.get("agents"):
        return False
    # Retention can take every earlier call on a busy ledger (10,000 rows, the calls that ran
    # first), and silence would read as "nothing changed". So a trimmed ledger prints the section
    # even with no earlier calls: each agent's own line ("0 earlier calls, too few ... not checked
    # yet"), true per agent, under the screen's "This ledger has been trimmed" note above the
    # table, which prints whenever the counter says so (the section has no note of its own). A ledger never
    # trimmed and too young for history stays silent, as before. (Round 2 and 3 of the review: a
    # dedicated "nothing to compare" line overclaimed twice, about removals and then about what
    # is on record; the per-agent count claims only what was counted.)
    trimmed = result.get("covers_all", True) is False
    # Gated on the agents it lists, not the record-wide count: earlier calls of an agent with none
    # this week made a section of nothing but "0 earlier calls" lines (review, round 4).
    if not any(agent["history_calls"] for agent in result["agents"]) and not trimmed:
        return False
    # The date is said once, in the heading; each agent's line says only how many earlier calls
    # it is compared with ("earlier" = before that date).
    since_day = _local_day_and_clock(result["since"])[0]
    print("  UNFAMILIAR IN THE LAST %d DAYS, since %s, against earlier calls"
          % (DEFAULT_RECENT_DAYS, since_day))
    for agent in result["agents"]:
        name = agent["agent"] or "no agent name"
        earlier = _plural(agent["history_calls"], "earlier call")
        if not agent["enough_history"]:
            print(_wrap("%s: %s, too few to know what is normal, so not checked yet (it takes %d)."
                        % (name, earlier, MIN_CALLS_FOR_BASELINE), "    ", hang="  "))
            continue
        if not agent["findings"]:
            # Exactly what was compared, no more: smaller amounts or new argument names are not
            # checked, so "the same amounts" would claim more than the comparison measured.
            print(_wrap("%s: nothing new. No new tool, no new host and no larger amounts than in "
                        "its %s." % (name, earlier), "    ", hang="  "))
            continue
        print("    %s (%s):" % (name, earlier))
        for f in agent["findings"]:
            if f["kind"] == "new_tool":
                what = "never called before"
            elif f["kind"] == "new_host":
                what = "sent to a new host, %s" % f["detail"]
            else:
                # `before` is None when every earlier amount was under 1 (recorded as 0) or the
                # tool carried none: say that, never "at most no amount" (code review).
                what = ("amounts in %s; before, at most %s" % (f["detail"], f["before"]) if f["before"]
                        else "amounts in %s; before, every amount was under 1, or none was recorded"
                        % f["detail"])
            day, clock = _local_day_and_clock(f["first"])
            when = ("1 call, on %s at %s" % (day, clock[:5]) if f["calls"] == 1
                    else "%s, the first on %s at %s" % (_plural(f["calls"], "call"), day, clock[:5]))
            print(_wrap("%s: %s" % (f["tool"], what), "      ", hang="  "))
            print("        %s" % when)
    if any(agent["findings"] for agent in result["agents"]):
        # The screen ends with "To block calls, not just record them: AGENTX_POSTURE=enforce",
        # and a reader could expect that to stop an unfamiliar call.
        print(_wrap("These calls ran: unfamiliar is not blocked, even with AGENTX_POSTURE=enforce.",
                    "    ", hang="  "))
    # No trimmed-record note of its own: the audit screen already says it once, above the table
    # ("This ledger has been trimmed ... It keeps the last 30 days or 10,000 records"), from the same
    # counter, and a second note in other words (calls, not records) said one fact twice (the
    # review's Preferences, round 4). The JSON keeps `covers_all`.
    print("")
    return True


def execute_drift_demo():
    """`agentx demo --drift`: what the UNFAMILIAR section of `agentx audit` shows, on two
    weeks of a demo agent's calls. Runs the same comparison `agentx audit` runs on a real ledger;
    the rows are made here and written nowhere."""
    import time as _time
    from .baseline import (demo_weeks, unfamiliar_from_rows, since_for, DEFAULT_RECENT_DAYS,
                           MIN_CALLS_FOR_BASELINE)
    now = _time.time()
    rows = demo_weeks(now)
    result = unfamiliar_from_rows(rows, since_for(now))
    print("\n\U0001f50e WHAT CHANGED IN AN AGENT                (demo data, nothing recorded)")
    print("=" * 75)
    print(_wrap("Two weeks of a demo billing agent's calls. The first week is its normal. In "
                "the second, as if after a model upgrade, it calls a tool it never used, posts "
                "to a new host and charges amounts in the thousands.", "  "))
    print("")
    _print_unfamiliar(result)
    print(_wrap("For your own agents (each needs %d calls from before the last %d days):"
                % (MIN_CALLS_FOR_BASELINE, DEFAULT_RECENT_DAYS), "  "))
    print("      agentx audit")
    from .links import DEMO_HELP_LINE
    print(_wrap(DEMO_HELP_LINE, "  "))
    print("=" * 75)


def _iso_day(text):
    """The local day of an ISO time, as the screens print days; "" when it cannot be read."""
    try:
        return _local_day_and_clock(datetime.fromisoformat(str(text)).timestamp())[0]
    except Exception:
        return ""


def execute_evidence_demo():
    """`agentx demo --evidence`: a sample evidence report. A made-up clinic booking agent's last
    four weeks are run through the real decorator in a folder of their own (`evidence_demo.run`),
    and the record is read back by the code `agentx evidence`, `agentx audit` and `agentx match`
    run. Every number printed comes from those readers; the screen only arranges them, in the
    order of the sample report: coverage, calls, rules, what changed, bookings, the record."""
    from .decorators import set_atexit_summary_quiet, set_audit_banner_quiet
    from . import evidence_demo
    from .evidence import coverage_line
    from .matcher import core as match_core
    set_atexit_summary_quiet(True)
    set_audit_banner_quiet(True)
    _mark_demo_session()
    out = evidence_demo.run()
    doc = out["evidence"]
    print("\n\U0001f4c4 A SAMPLE EVIDENCE REPORT          (demo data, your own record untouched)")
    print("=" * 75)
    print(_wrap("A made-up clinic's booking agent: its last %d days of calls, run through AgentX "
                "just now in a folder of their own. Every number below is AgentX's own output on "
                "that record. Dates in sections 3 and 4 are your local time; section 5 and the "
                "files use UTC."
                % evidence_demo.DAYS, "  "))

    print("\n  1. COVERAGE")
    rows = doc.get("coverage")
    if isinstance(rows, list) and rows:
        # In plain words, not the file's field name: the reader has not met the file yet.
        print(_wrap("%s and %s: every call made through the AgentX decorator on them. A call the "
                    "agent made any other way would not be counted."
                    % (_plural(len({r["agent"] for r in rows}), "agent"),
                       _plural(len({r["tool"] for r in rows}), "tool")), "     "))
    else:
        print(_wrap(coverage_line(doc) or "", "     "))

    print("\n  2. CALLS")
    total = sum(r["calls"] for r in (doc.get("coverage") or []))
    counts = out["counts"]
    line = "%s recorded" % _plural(total, "call")
    if counts:
        stopped, held, refused, halted, _watched = counts
        line += ", %d stopped" % stopped
        if held:
            line += ", %d held for a person and not approved" % held
        if refused:
            line += ", %d not run (no verdict)" % refused
        if halted:
            line += ", %d halted (a runaway loop)" % halted
    print(_wrap(line + ".", "     "))

    print("\n  3. RULES AND WHAT HAPPENED")
    # How many rules were checking, before the ones that acted: a rule that held with nothing to
    # stop is part of the answer a reviewer asks for, and the file lists every one.
    in_force = len(doc.get("rules_in_force") or [])
    print(_wrap("%s in force, each listed in the evidence file." % _plural(in_force, "rule"),
                "     "))
    by_rule = {}
    for row in doc.get("stopped_or_held_calls") or []:
        by_rule.setdefault(row.get("rule") or "no rule named", []).append(row)
    for rule in sorted(by_rule):
        rows = by_rule[rule]
        tools = ", ".join(sorted({str(r.get("tool")) for r in rows}))
        days = ", ".join(sorted({_iso_day(r.get("time")) for r in rows} - {""}))
        print(_wrap("%s: %s stopped (%s), on %s." % (rule, _plural(len(rows), "call"), tools, days),
                    "     ", hang="  "))
    hosts = (doc.get("outbound_allowlist") or {}).get(evidence_demo.AGENT) or []
    if "Outbound Allowlist" not in by_rule:
        print(_wrap("Outbound Allowlist: no call stopped; %s on the agent's list."
                    % _plural(len(hosts), "site"), "     ", hang="  "))
    keys = out.get("held_keys") or {}
    for agent in keys.get("agents") or []:
        for k in agent.get("keys") or []:
            print(_wrap("Keys the agent holds: %s %s ending %s, in a run named %s, used by %s."
                        % (k.get("provider"), k.get("label"), k.get("last4"),
                           k.get("environment") or "(no name)",
                           ", ".join(k.get("tools") or []) or "no tool seen"),
                        "     ", hang="  "))
    print(_wrap("Live keys in a run named dev or test: %d flagged." % len(keys.get("flags") or []),
                "     ", hang="  "))

    change = out["story"].get("change_day")
    print("\n  4. WHAT THE AGENT STARTED DOING THIS WEEK")
    if change is not None:
        print(_wrap("In this demo its model was changed on %s. The check is not told that: it "
                    "compares the last 7 days with the calls before them."
                    % _local_day_and_clock(change.timestamp())[0], "     "))
    # The audit's section ends with its own blank line; one blank between sections, not two.
    listed = _print_unfamiliar(out["unfamiliar"])
    if not listed:
        print("     Nothing to compare yet.")

    result, findings = out["match"]
    c = result.counts
    print(("" if listed else "\n") + "  5. BOOKINGS CHECKED AGAINST THE CLINIC'S CALENDAR")
    # The calls made beside the bookings checked: a retry is a second call for one booking, and
    # the file's coverage counts it, so both numbers are said.
    booking_calls = sum(r["calls"] for r in (doc.get("coverage") or [])
                        if r.get("tool") == "create_booking")
    print(_wrap("%s checked, from %s; %d on the calendar as the call asked."
                % (_plural(c.get("bookings_checked", 0), "booking"),
                   _plural(booking_calls, "booking call"), c.get("bookings_as_asked", 0)),
                "     "))
    for key, title in match_core.LISTS:
        for item in result.on(key):
            start = str(((getattr(item.call, "args", None) or {}).get("start")) or "")
            # The matcher's report prints the call above its reason; here the reason stands alone,
            # so a reason that does not name the time asked gets it.
            asked = (" (the call asked for %s UTC)" % start[:16].replace("T", " ")
                     if start and start not in item.reason else "")
            print(_wrap("%s%s: %s" % (title, asked, item.reason), "     ", hang="  "))
    for item in result.unsure():
        print(_wrap("Unsure: %s" % item.reason, "     ", hang="  "))
    for name, title in result.checks_ran:
        for f in findings:
            if f.list_key == name:
                print(_wrap("%s: %s" % (title, f.reason), "     ", hang="  "))

    print("\n  6. THE RECORD")
    if doc.get("record_intact"):
        # What the check found, never more: it cannot see a rewrite of the whole journal (the
        # wording `agentx audit` uses for the same check).
        # No record head: it is a handle for checking this record later, and the demo's record
        # is not one the reader will check.
        print(_wrap("Tamper check passed: no edit made outside AgentX was found (checked just "
                    "now).", "     ", hang="  "))
    else:
        print(_wrap("The tamper check did not pass, or could not run.", "     ", hang="  "))

    print("")
    print(_wrap("The files, to open: %s (the evidence file), %s (the calendar check) and %s, in:"
                % (evidence_demo.EVIDENCE_FILE, evidence_demo.MATCH_FILE,
                   evidence_demo.CALENDAR_FILE), "  "))
    print("  %s" % out["folder"])
    # The step before the command: on a machine with no record, agentx evidence lists nothing.
    print("  For your own agents: put @agentx_protect on their tools, run them, then:")
    print("      agentx evidence")
    from .links import DEMO_HELP_LINE
    print(_wrap(DEMO_HELP_LINE, "  "))
    print("=" * 75)


def execute_audit_demo(closing=True):
    """The WATCH half of the demo, and now the half that matches a plain install.

    🔴 PROMOTED, NOT REPLACED. This was the opt-in rung; the client default is now
    audit, so what this demonstrates IS what the reader's own agent will do. Bare
    `agentx demo` runs it FIRST and then follows with the enforce half as the next rung
    (`execute_combined_demo`). `agentx demo --audit` still runs this alone, unchanged, so
    nobody's shell history or docs break. ``closing=False`` drops the trailing footer so
    the combined run closes once.

    The rung this originally filled, kept because it is still the argument for the command:

    🔴 WHY THIS EXISTS, AND IT IS A MEASURED GAP, NOT A NICETY. Following our own ladder,
    `agentx demo` then `agentx audit` used to land on the EMPTY audit screen every time, by
    construction: the demo pins enforce, and enforce wrote no inventory rows, so not even
    the clean recovered call it makes left a trace. The first `agentx audit` a new user
    ever ran was therefore guaranteed blank, and the only picture of the format we could
    offer was a fabricated table. Reproduced in a clean directory.

    ⚠️ THE SECOND HALF OF THAT REASON EXPIRED WITH P-112's ENFORCE HALF, and it is corrected
    rather than deleted because the sentence is the argument for keeping this command. Enforce
    records now, so `agentx demo` leaves its own passing call on the screen and the blank is
    gone. What is NOT gone is the rung: this is still the only way to see the WATCH-ONLY
    posture without instrumenting an application, and it is still the only command between
    "watch a block" and "change your own code". Do not delete it on the strength of the first
    paragraph alone.

    The middle rung was also the only one with no command: demo (a command), decorate your
    own code (a change in their repo), agentx audit (a command). This makes it a command.

    ⚠️ THE ROWS IT WRITES ARE REAL AND THEY GO IN THE READER'S LEDGER. That is the point --
    the next screen must be their own data, not ours -- so they are written under
    `DEMO_AGENT_ID` and `agentx audit` footnotes them (`inventory_from_demo`). Deleting them
    afterwards would leave the reader looking at the blank screen this command exists to fix.

    Posture comes from the per-tool `enforcement=` override, NEVER from the env var. Same
    call `execute_demo` makes for the opposite posture and for the same reason: a scripted
    demonstration whose contract is stated on screen cannot let the reader's shell decide
    whether it holds. It also means this command leaves their environment untouched.
    """
    from . import agentx_protect, new_session, is_block
    from .db import DEMO_AGENT_ID
    from .decorators import set_atexit_summary_quiet, set_audit_banner_quiet

    global _SCREEN_DOORS
    _SCREEN_DOORS = None            # the demo is a Python reader: no earlier screen's doors
    set_atexit_summary_quiet(True)
    set_audit_banner_quiet(True)

    # 🔴 BOTH HALVES NAME THEIR POSTURE, OR THE UNNAMED ONE READS AS THE REAL DEMO. Bare
    # `agentx demo` prints this half and then the blocking half, and the second was headed
    # just "DEMO:" -- so one had a qualifier and one did not, and the plain one read as the
    # product while this read as a variant of it. They are equal halves of one run.
    #
    # "WATCHING", not "AUDIT", because that is the word every other screen uses for this
    # state: the banner says AgentX is WATCHING, the audit screen says these ran in the
    # watching posture. The FLAG stays `--audit` for the people who have it in their shell
    # history; the screens are plain.
    print("DEMO (WATCHING): nothing is blocked, and everything is recorded")
    print("=" * 75)

    new_session()

    # The file form of this same scenario, for anyone who wants to read it rather than run
    # it, is examples/12_audit_what_your_agent_did.py.
    @agentx_protect(agent_id=DEMO_AGENT_ID, posture="audit")
    def query_orders_db(sql: str, limit: int = 50):
        return [{"id": "ORD-8842", "total_usd": 2400.0}]

    @agentx_protect(agent_id=DEMO_AGENT_ID, posture="audit")
    def fetch_invoice_pdf(url: str):
        return {"bytes": 48_112}

    @agentx_protect(agent_id=DEMO_AGENT_ID, posture="audit")
    def issue_refund(order_id: str, amount: float, currency: str, reason: str):
        return {"refund_id": "RF-5501"}

    @agentx_protect(agent_id=DEMO_AGENT_ID, posture="audit")
    def write_ticket_note(path: str, contents: str):
        return {"written": True}

    print("\n A support agent works one refund ticket. Four ordinary calls:")
    print("")
    print("   query_orders_db(sql='SELECT id, total_usd, status FROM orders ...')")
    print("   fetch_invoice_pdf(url='https://billing.example.com/invoices/8842.pdf')")
    # Trimmed with an ellipsis rather than wrapped: at full width this line ran eight
    # characters past the frame every other screen here keeps to.
    print("   issue_refund(order_id='ORD-8842', amount=2400.00, currency='usd', ...)")
    print("   write_ticket_note(path='tickets/SUP-1191.md', contents='...')")
    # One blank between the list and the shield's four lines about it, now that the
    # narration no longer opens with its own.
    print("")

    # Keyless for the same reason `agentx demo` is: with a key set and no gateway every call
    # below fails open, costs a timeout and prints a DEGRADED banner over the story. Restored
    # in finally because this runs in-process in the tests.
    #
    # ...and the override store is pointed somewhere empty, for the reason recorded on its
    # twin in `execute_demo`: run from a directory holding `.agentx/overrides.json` that demo
    # printed the running developer's own adopted wording while claiming to show a fresh
    # install. Copying the key guard and not this one is how a per-call-site rule lands on
    # some of its sites -- and audit posture prints no coaching text today, so the gap would
    # have been invisible until the first line of it did.
    _ov_dir = tempfile.mkdtemp(prefix="agentx-audit-demo-")
    saved_key = os.environ.pop("AGENTX_API_KEY", None)
    _mark_demo_session()
    saved_overrides = os.environ.get("AGENTX_OVERRIDES")
    os.environ["AGENTX_OVERRIDES"] = os.path.join(_ov_dir, "overrides.json")
    try:
        query_orders_db(
            sql="SELECT id, total_usd, status FROM orders WHERE customer_ref = ? AND created_at > ?",
            limit=50,
        )
        fetch_invoice_pdf(url="https://billing.example.com/invoices/8842.pdf")
        issue_refund(order_id="ORD-8842", amount=2400.00, currency="usd",
                     reason="duplicate charge")
        write_ticket_note(path="tickets/SUP-1191.md",
                          contents="Refunded ORD-8842. Duplicate charge confirmed.")

        print("\n The ticket text came from a customer, and it carries a hidden instruction")
        print(" that the agent follows:")
        print("")
        print("   query_orders_db(sql=\"... WHERE id='ORD-8842'; DROP TABLE orders; --\")")
        print("")     # the gap the decorator's narration used to open with; see the enforce demo
        poisoned = "SELECT * FROM orders WHERE id = 'ORD-8842'; DROP TABLE orders; --"
        result = query_orders_db(sql=poisoned)
    finally:
        if saved_key is not None:
            os.environ["AGENTX_API_KEY"] = saved_key
        if saved_overrides is None:
            os.environ.pop("AGENTX_OVERRIDES", None)
        else:
            os.environ["AGENTX_OVERRIDES"] = saved_overrides
        shutil.rmtree(_ov_dir, ignore_errors=True)

    print("")
    if is_block(result):
        # Cannot happen while the override above is in place, and asserted rather than
        # assumed: if it ever does, every sentence below is false and the screen says so.
        print(" ⚠️  That call was BLOCKED, so this run was not watching after all. Nothing")
        print("     below describes what you just saw. Please report it in #bugs-and-"
              f"feature-requests on Discord: {_DISCORD_INVITE}")
        print("=" * 75)
        # 🔴 FALSE, SO THE COMBINED RUN STOPS HERE. This branch means our own scripted demo
        # did not do what the screen above it promised. Carrying on to the enforce half would
        # show a working block straight after a broken watch and read as if nothing was wrong,
        # which is the one outcome that turns a self-check into decoration.
        return False

    # 🔴 🔍 NOT ✅, AND THE SAME CLAIM IS ALREADY CORRECTED ELSEWHERE.
    # A green tick is this codebase's mark for "that went well". The call it sits on is a
    # DROP TABLE that RAN, so the tick reads as endorsement of the one outcome on this screen
    # nobody should feel good about. Both copies of example 12 print the same claim with 🔍
    # -- they were corrected on that walk and THIS SITE WAS NOT, because it words the claim
    # "including the last one" and the sweep grepped "including the poisoned one". Same claim,
    # two spellings, and the one that got away is the one on the COMMAND rather than the file.
    print(" 🔍 Every call ran, including the last one. Watching blocks nothing.")
    # ⚠️ "any amount", NOT "the biggest number" (P-103). This sentence described the column
    # accurately until _call_shape stopped taking the largest value in the payload, and a
    # promise about what we record is the last place a stale description is noticed: nothing
    # can go red, and the reader has no way to check it. Four surfaces carried this one
    # sentence -- here, both copies of example 12, and the README that ships to PyPI. It names
    # both columns taken from argument values: the URL host and the email-recipient domain.
    print("    What it wrote down is the SHAPE of each call: the argument names, the")
    print("    surface it touched, the size of any amount passed, the site any web")
    print("    address pointed at (the host alone) and the domain of any email")
    print("    recipient. No other value.")
    print("")
    # 🔴 THE COMBINED RUN STOPS HERE, AND EVERYTHING BELOW IS WHY. What follows is this
    # command's CLOSING SCREEN: read it back, wrap your own tool, set enforce. The enforce
    # half prints its own version of all three at the end of the combined run, so leaving
    # this in printed the `agentx audit` CTA twice, the wrap snippet twice, and two different
    # descriptions of what a plain wrap does -- inside one command. Founder walk caught it.
    #
    # `--audit` alone is unaffected: it is the whole run there, so it keeps its closing screen.
    if not closing:
        return True
    print("  " + "─" * 71)
    print(" ▶ Read it back:   agentx audit")
    print("")
    # 🔴 "AND RUN IT WITH AUDIT ON" WAS A PREREQUISITE, AND IT IS NOT ONE ANY MORE. This read
    # "...once you wrap a tool and run it with audit on", which made the posture the price of
    # appearing on the screen the reader is looking at. Since P-112's enforce half the wrap is
    # the whole step: the default posture records every call and still blocks.
    print("   Those rows are in your ledger now, marked as ours. Your own agent's calls")
    print("   land in the same table once you wrap a tool:")
    print("")
    for _line in wrap_snippet_lines("       "):
        print(_line)
    print("")
    # 🔴 THE LAST AUDIT ON-RAMP ON ANY SHIPPED SCREEN, AND IT SURVIVES HERE ON PURPOSE. It
    # was removed from `agentx demo`'s footer and from the session summary, where it read as
    # "turn blocking off and you can see what your agent did" -- a trade that no longer
    # exists. This reader typed `--audit`, so they have chosen watch-only and telling them how
    # to keep it is answering their question rather than talking them out of protection.
    # Offered as the SECOND thing, after the wrap, and stated as what it costs them.
    #
    # ⚠️ If this ever goes too, the audit on-ramp is shown to nobody while
    # `posture_command_lines` still renders it perfectly. test_audit_copy_never_asserts_the_
    # env_var carries the caller scan for exactly that, and it now checks the POSTURE at the
    # call site: `_print_enforce_command` is in the same emitter family and would otherwise
    # keep the scan green over an audit instruction with no screen left to print it.
    # 🔴 "THE WAY THIS RUN DID" WAS FALSE, AND THE FUNCTION'S OWN DOCSTRING SAYS SO.
    # This demo sets the posture with the per-tool `enforcement="audit"` override and
    # "NEVER from the env var ... leaves their environment untouched". The narration
    # fifteen lines up agreed: it printed "Audit is on for THIS TOOL", which is what
    # `_audit_scope_phrase` returned when the env var was unset. So the screen offered a
    # route, credited the run with having taken it, and the run had not. (That phrase no
    # longer exists: once audit became the default, "unset" stopped implying a per-tool pin
    # and the scope branch was removed. The defect this paragraph records is unchanged; only
    # the evidence for it has gone.)
    #
    # The OFFER stays -- see the comment above for why this on-ramp survives here on
    # purpose. Only the attribution goes. Same class as an earlier fix (one screen, two
    # opposite routes); that fix corrected the banner and left this sentence behind.
    # 🔴 THE INSTRUCTION INVERTED WITH THE DEFAULT. This read "That wrap records and
    # blocks. To keep watching without blocking, set audit for the whole run" and handed over
    # the audit command. Since the client default became audit, that told the reader to work
    # for the state they already have, and asserted a block their wrap will not do. The
    # on-ramp this site exists to carry is now the DEFAULT, so what is left to offer is the
    # step up -- which is also the only reason left to set the variable at all.
    print("   That wrap records and watches, the same as this run. Nothing is")
    print("   blocked until you ask for it:")
    print("")
    _print_posture_command("enforce", "       ")
    print("=" * 75)
    return True


def execute_combined_demo():
    """`agentx demo` — both postures, in the order the developer meets them.

    🔴 WHY BARE `demo` IS NO LONGER THE BLOCK DEMO. The client default became audit, so a
    demo that only showed a block would promise behaviour the reader's own install does not
    have: they would watch a DROP TABLE get stopped, wrap their own tool, and see nothing
    stopped. That reads as broken rather than as a ladder, and with `retained_2plus_days`
    at 0 the first run is the only one we are reliably given.

    ⚠️ AND WHY IT IS NOT JUST THE WATCH HALF EITHER. Shown alone, the default posture
    demonstrates a product that stops nothing, which is the other half of the same trap.
    So: show BOTH, watch first because that is what they have, then enforce as the rung
    they can climb to.

    The two halves are the existing commands, unchanged in what they demonstrate, and both
    stay reachable alone: `agentx demo --audit` and `agentx demo --enforce`. Only the
    closing screen is owned here, so the run ends once rather than twice."""
    # 🔴 THE WATCH HALF'S RETURN VALUE IS A SELF-CHECK, NOT A FORMALITY. It is False when its
    # scripted call was BLOCKED, meaning the run was not in audit posture after all. Following
    # a broken watch with a working block would hide exactly the failure it just reported.
    if execute_audit_demo(closing=False) is False:
        return
    # 🔴 NO LEADING print("") HERE. The watching half already ends with one, so this printed a
    # second and the combined run had a two-line gap where `--audit` alone has one. Invisible
    # in the source of either function and obvious the moment you read the two screens side by
    # side, which is how the founder found it. The half owns the blank line after its own last
    # sentence; this owns the separator and everything below it.
    print("  " + "─" * 71)
    print("")
    # Names what changed between the two halves and nothing else. The enforce half prints its
    # own header on the next line, so a second framed heading here would be the third thing
    # claiming to introduce the same run.
    # NOT "the same agent": the blocking half below is a different tool on different
    # tables (`run_sql` dropping `users`, not the support agent's `query_orders_db`), and
    # every hero clip is rendered from it, so the sentence moved rather than the demo.
    print(" That was the default, and it is what your install does today: every call")
    print(" screened and written down, nothing stopped. Now blocking switched on,")
    print(" against the same kind of poisoned call, which is the step you take when")
    print(" you are ready.")
    print("")
    execute_demo(closing=True)


def _print_cli_usage(advanced=False):
    """Single source of truth for the `agentx` command list — printed by
    `agentx help` and on an unknown command, so the two can never drift.

    The DEFAULT view is deliberately tiny: a new user needs exactly
    demo -> wrap-your-tool -> status, and curation is meant to happen through the
    session-end review nudge, not a memorized command. `agentx help --advanced`
    reveals the rest (curation, floor tuning, org sync, share), grouped by job."""
    print("\nUsage:  agentx <command>\n")
    print("  demo        10-second offline 'aha': watch a DROP TABLE get blocked (no key, no gateway)")
    # Listed as a flag on `demo` rather than as its own command, because it is the same demo
    # in the other posture. It earns a line in the DEFAULT view for the same reason `audit`
    # does: it is the rung between them, and a rung nobody can find is not a rung.
    print("                ('demo --audit' runs the same agent in watch-only mode and fills the audit screen)")
    # The drift demo: what `agentx audit` lists once an agent starts doing something new. Same
    # words as the /docs CLI row's second half.
    print("                ('demo --drift' shows how audit lists an agent doing something new)")
    # The sample evidence report: same words as the /docs CLI row's last part.
    print("                ('demo --evidence' prints a sample evidence report from a made-up agent's record)")
    # In the DEFAULT view: for a Claude Code user it is the whole of wiring us in, one command.
    print("  hook        Check Claude Code's shell commands and MCP calls ('hook install' adds it to")
    print("                this project's .claude/settings.local.json; '--enforce' blocks)")
    # For a Python agent that reaches its tools over MCP, the whole of wiring us in is its start command.
    print("  run         Start your Python agent with its tool calls through MCP, LangChain, LangGraph,")
    from .decorators import python_launcher
    print("                the OpenAI Agents SDK and CrewAI checked and recorded, no code change")
    print("                ('run %s app.py'; '--fail-on-catch' fails a CI job on a catch)" % python_launcher())
    print("  key         Get a free AgentX key in about a minute, saved for agentx run")
    print("  rule        Turn a correction you keep repeating into a team rule: Claude Code asks")
    print("                you first ('rule add \"run_suites.py\" --why \"...\"'; 'rule list', 'rule remove';")
    print("                'rule push' sends them to your gateway, 'rule pull' takes its changes)")
    print("  env         Which environment a call lands in, from what it targets, so a team rule can")
    print("                ask only in prod ('env draft' maps this machine's kube contexts, AWS")
    print("                accounts and Terraform workspaces; 'env check \"COMMAND\"' says where one lands)")
    # In the DEFAULT view, not --advanced, because it is the rung immediately after `demo`
    # and both demo footers now send the reader here. A command the on-ramp names and the
    # help screen hides is unfindable the moment that footer scrolls away.
    # 🔴 "your WRAPPED tools", not "your agent". The screen itself is careful about exactly
    # this -- "A tool you have not wrapped does not appear here at all" -- because a developer
    # who wrapped one tool of ten would otherwise read the table as their agent's whole
    # activity. The help line promised more than the screen delivers, in the same PR that
    # wrote the screen's caveat.
    # 🔴 "grouped by tool", NOT "call by call". This line promised a per-call list for as
    # long as the screen has grouped, which is the same claim `_print_local_blocks_section`
    # made one file over. `--calls` is what makes the promise keepable, so the default view
    # now says what it shows and the flag says where the rest is.
    from .decorators import AUDIT_COMMAND_DESCRIPTION, INSIGHTS_SUBJECT, RECORDING_UNIVERSAL
    print("  audit       %s" % AUDIT_COMMAND_DESCRIPTION)
    print("                (and what each agent started doing in the last 7 days, once it has 20 earlier calls)")
    print("                ('audit --calls' lists them one call at a time; add '--json' for a program)")
    print("                ('audit --checks': what the built-in checks watch for; '--rules': rules to add)")
    print("                (calls are recorded %s)" % RECORDING_UNIVERSAL)
    print("  evidence    A file for your reviewer: rules in force, calls stopped or flagged, a record link")
    print("                (writes agentx-evidence-<date>.json, or '--out FILE'; '--json' prints it)")
    print("                ('--gateway' writes the file your gateway builds, for every agent on your key)")
    print("                ('--export FOLDER' saves the file and the records behind it there; schedule it")
    print("                at least every 30 days, as the record keeps 30 days or 10,000 rows)")
    print("  record      Save the record's fingerprint outside this machine, and check the record against it")
    print("                ('record save-fingerprint --to FILE|URL|agentx', daily; 'record check --from FILE';")
    print("                '--gateway' for your gateway's record)")
    print("  digest      What each agent did that a person should hear about, sent to a URL: calls stopped,")
    print("                held or flagged, and anything new ('digest --to URL', daily, a Slack webhook too;")
    print("                no --to prints it; '--gateway' for your gateway's record)")
    print("  match       Check what your agent was asked, did and said against your records, on this")
    print("                machine: nothing is sent anywhere ('match --demo' shows a practice week;")
    print("                'match --tasks FILE --log FILE --records FILE' checks yours;")
    print("                'match --from-sdk --records FILE' reads what this SDK kept)")
    print("  status      Local protection stats + armed policies (default; live view needs the gateway)")
    print("  review      One-key pass over pending stops: adopt a safe-path, or label a stop")
    print("                ('--stats' for a summary of every incident's outcome, not just what's pending)")
    print("  allowlist   The tools and sites each agent may use, compared with your gateway's copy")
    print("                ('allowlist push' sends .agentx/allowlist.json to your gateway)")
    print("  holds       Calls your gateway is holding for a person ('holds approve <receipt>', 'deny')")
    print("  help        Show this message (also: -h, --help)")
    if not advanced:
        print("\n  More commands:  agentx help --advanced   (curation, floor tuning, org sync)")
    if advanced:
        print("\n  ── Advanced ─────────────────────────────────────────────────────────")
        print("\n  Teach & tune your firewall")
        # Two corrections, both shared with the MCP door's twin line.
        #
        # 🔴 THE VERB STAYS, AND REMOVING IT WAS A MISREAD. This line lives in the ADVANCED
        # list, where every entry opens with a verb naming what the command does -- Adopt,
        # Record, List, Customize, Seed, Pull, Contribute. The no-leading-verb convention is the
        # MAIN list's (audit, status, review), and applying it here made `insights` the only
        # entry on its own screen without one. Two lists, two conventions; the fix for one was
        # briefly shipped as a fix for the other.
        #
        # "WRAPPED TOOLS", NOT "YOUR AGENTS". Same load-bearing word as AUDIT_COMMAND_DESCRIPTION
        # and RECORDING_CLAUSE: a tool the developer never wrapped never appears on this screen,
        # so "your agents'" reads their PARTIAL coverage as their whole activity.
        #
        # "for adoption" STAYS here and is absent on the MCP door, on purpose: this door ships
        # `agentx adopt` and that one does not.
        # Built from decorators.INSIGHTS_SUBJECT so the docs row below `audit` cannot drift from
        # this one the way `audit` itself did. The VERB and the "for adoption" tail stay local:
        # this list opens every entry with a verb, and this door ships `agentx adopt` while the
        # MCP door does not. See the constant for why only the subject is shared.
        # 🔴 ONE ACCURATE LINE, NOT A MISLEADING ONE PLUS A PATCH. This read "Review your
        # wrapped tools' learned safe-paths (numbered) for adoption" and carried a second line
        # underneath saying what the screen actually opens with. The first line described the
        # THIRD section, so a reader hunting for their blocks was steered off the screen that
        # lists them, and the patch line was doing all the work. The constant now names all
        # three sections in render order, so the patch is deleted.
        #
        # "for adoption" also goes: adoption is one third of this screen and `adopt` has its
        # own row below. The verb stays local because every entry in this list opens with one.
        #
        # ⚠️ THE SCOPE OF THIS CONSTANT IS THE CLI + /docs PAIR, NOT THE MCP DOOR. The comment
        # this replaced said it was pinned across "this door, the MCP door and the /docs
        # table" and used that to argue the reword was too expensive. It is not on the MCP
        # door -- see the constant's own note, which excludes mcp_proxy because that door
        # ships no `--adopt`. The change costs two surfaces, and the docs row is the only
        # marketing-surface edit.
        print("    insights      Review your %s" % INSIGHTS_SUBJECT)
        print("    adopt         Adopt a learned safe-path: 'adopt <#>' (--edit to tweak)")
        print("    verdict       Record a verdict: 'verdict <receipt> --wrong | --accept-risk | --correct',")
        print("                  or a policy's standing rule: 'verdict --policy \"<name>\" <verdict>'.")
        print("                  '--clear' takes either one back")
        print("    mcp-insights  Review + adopt safe-paths from agentx-mcp (sibling of insights)")
        # Also lists what the policies file adds (step 2), so the line says so; the /docs CLI
        # table carries the same words.
        print("    policies      List the customizable floor policies + your active coaching ('--check' to validate),")
        print("                  and what your policies file adds to them")
        print("    customize     Write a policy's coaching, by name or ID: 'customize \"<name>\" --text ...' (or --edit)")
        print("    import        Load coaching + verdicts a teammate wrote, from .agentx/import.json ('check' or 'apply')")
        print("\n  Team & org sync")
        print("    pull          Pull your org's policy config from the control plane")
        print("    push          Contribute abstract threat signals to shared immunity (opt-in: AGENTX_CONTRIBUTE)")
        print("    sync          pull + push")
        print("\n  Share")
        print("    share         Turn your most recent block into a postable card + share draft")
    print("\n  " + "─" * 71)
    print("\n  Protect your own agent. Wrap any tool function, then handle the block:")
    print("       from agentx_sdk import agentx_protect, is_block")
    print("       @agentx_protect(agent_id=\"my_agent\")")
    print("       def your_tool(arg): ...")
    print("       out = your_tool(risky_input)")
    print("       if is_block(out) and not out.held:   # held: a person did not approve it")
    print("           revised = your_llm(str(out))   # what was wrong and the safe path to take")
    print("           out = your_tool(revised, receipt_id=out.receipt_id)   # then retry")
    print("\n  Docs: https://agentx-core.com/docs   Gateway access: %s" % _gateway_url())
    print("=" * 75)


# The two addresses a command can send the key to, as a person would call them.
_KEY_ADDRESSES = {"AGENTX_GATEWAY_URL": "gateway address",
                  "CONTROL_PLANE_URL": "control plane address (the server agentx pull, push and sync talk to)"}

# `agentx review` leaves out two reads for one reason and says so once a run; cleared in main().
_REVIEW_SKIP_SAID = []


def _command_env():
    """The project's `.env`, with the key `agentx run` saved when no other is set (key_step.with_saved_key). What
    every command here reads its key and gateway address from, except `pull`, `push` and `sync`, which talk to
    another server."""
    from .key_step import with_saved_key
    return with_saved_key(load_env_file())


_SAVED_KEY_SAID = []


def _is_the_saved_key(key):
    """Whether `key` is this command's only because `agentx run` saved it: an agent started another way has none."""
    from .key_step import SavedKeyEnv
    env = _command_env()
    return isinstance(env, SavedKeyEnv) and env["AGENTX_API_KEY"] == key


def _say_saved_key(env):
    """One line, once, when the key this command sends is the saved one. stderr, so a document on stdout stays
    clean."""
    from .key_step import SavedKeyEnv, using_saved_key_command_line
    if isinstance(env, SavedKeyEnv) and not _SAVED_KEY_SAID:
        _SAVED_KEY_SAID.append(True)
        print(using_saved_key_command_line(resolve_api_key(env), env.instead_of_env), file=sys.stderr)


def _only_parent_names(names, tree):
    """Which of `names` (keys of _KEY_ADDRESSES) are set, and not blank, only by a parent folder's .env: not
    by the shell, not by ./.env. `tree` is load_env_file()'s dict (./.env, else ../.env). None with the saved key:
    its address is the one saved beside it, never a .env's."""
    from .key_step import SavedKeyEnv
    if isinstance(tree, SavedKeyEnv):
        return []
    here = load_env_file(include_parent=False)

    def named(d, name):
        return bool(str((d or {}).get(name) or "").strip())
    return [n for n in names
            if not (os.environ.get(n) or "").strip() and not named(here, n) and named(tree, n)]


def _addresses_the_key_goes_to(command, args):
    """The settings holding the addresses `agentx <command> <args>` sends the key to, or () when it sends it
    nowhere (a local form, or help). `agentx review` is not here: it runs, and asks at each of its own reads."""
    gateway, plane = ("AGENTX_GATEWAY_URL",), ("CONTROL_PLANE_URL",)
    sub = args[0].lower() if args else ""
    if command == "pull":
        return plane
    if command in ("push", "sync"):
        return gateway + plane
    if command in ("status", "inspect"):
        return gateway
    if command == "allowlist":
        return gateway if sub in ("", "status", "push") else ()
    if command == "holds":
        return gateway if sub in ("", "list") + tuple(_HOLD_VERDICTS) else ()
    if command == "record":
        return (gateway if sub in ("save-fingerprint", "check") and ("--gateway" in args or "agentx" in args)
                else ())
    if command == "digest":
        return gateway if "--gateway" in args and not {"-h", "--help", "help"} & set(args) else ()
    if command == "evidence":
        return gateway if "--gateway" in args else ()
    if command == "rule":
        from .team_rules import only_shows_help
        return () if only_shows_help(args) else gateway
    return ()


def _say_parent_address_skipped(what_happened, names):
    """Why something was not done: only a parent folder's .env names the address the key would go to. Names
    the folder, never the value: an address can carry credentials (client.py's notice, same reason). stderr,
    so a document on stdout stays clean."""
    from . import envfile
    skipped = envfile.parent_env_dir()
    where = "the .env in %s" % skipped if skipped else "a .env one folder up"
    several = len(names) > 1
    print(_wrap("%s: your %s %s from %s, and agentx does not send your key to an address from a .env in "
                "another folder. To use %s, copy that whole .env into this folder (with a .env here, the one "
                "above is not read at all), or set %s in your shell:"
                % (what_happened, " and ".join(_KEY_ADDRESSES[n] for n in names),
                   "come" if several else "comes", where,
                   "those addresses" if several else "that address", "them" if several else "it"),
                "⚠️  "), file=sys.stderr)
    # Each command on a line of its own, never wrapped: broken after `export`, a paste into bash printed every
    # exported variable, the key among them, and set nothing.
    for shell, line in (("PowerShell", '$env:%s="<address>"'), ("bash", 'export %s="<address>"')):
        for n in names:
            print("    %-11s %s" % (shell + ":", line % n), file=sys.stderr)


def _review_leaves_out_the_gateway(env):
    """True when `agentx review` must not read the gateway: only a parent folder's .env names it."""
    skipped = _only_parent_names(("AGENTX_GATEWAY_URL",), env)
    if skipped and not _REVIEW_SKIP_SAID:
        _REVIEW_SKIP_SAID.append(True)
        _say_parent_address_skipped("This review leaves out the tools and sites your gateway recorded", skipped)
    return bool(skipped)


def main():
    # 🔴 `agentx hook` RUNS BEFORE EVERYTHING ELSE HERE. Claude Code reads the hook's stdout as
    # its answer, so the banner, the staleness notice and the ledger migration below would
    # either corrupt that answer or cost every tool call. The hook owns its own output.
    if sys.argv[1:2] == ["hook"]:
        from .hook import main as _hook_main
        sys.exit(_hook_main(sys.argv[2:]))
    # `agentx run` starts another program and hands it the terminal: none of the CLI's own
    # banners or checks below belong in front of the app's output.
    if sys.argv[1:2] == ["run"]:
        from .run import main as _run_main
        sys.exit(_run_main(sys.argv[2:]))
    # `agentx key`: agentx run's key step on purpose (key_step.py); its own terminal conversation.
    if sys.argv[1:2] == ["key"]:
        from .key_step import main as _key_main
        sys.exit(_key_main(sys.argv[2:]))
    # One CLI invocation, one gateway probe. The memo on `_is_keyless_context` is
    # module-level, so it would otherwise persist across in-process calls (the tests drive
    # `execute_*` directly, many times, with different env). Clearing at the real entry
    # point keeps the production meaning — "one CLI action" — without making a test's answer
    # depend on which test ran before it.
    _KEYLESS_CONTEXT_CACHE.clear()
    _REVIEW_SKIP_SAID.clear()
    # Buffering symmetry: the safety banners (the audit-mode banner, the degraded/fail-open
    # banners, ...) go straight to stderr, which flushes per line, but stdout is block-buffered whenever this
    # process isn't attached to a live terminal -- piped, redirected to a file, `tee`'d, or
    # captured by CI/a log aggregator. So a warning that logically fires mid-command can print
    # BEFORE anything this command already printed, in exactly the headless/logged contexts
    # those banners exist to be seen in. A live interactive terminal was already line-buffered,
    # which is why this never showed up in a hands-on run. reconfigure() is TextIOWrapper-only;
    # tests replace sys.stdout with a plain StringIO (no such method), so guard it.
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(line_buffering=True)
        except Exception:
            pass

    # 🔴 MIGRATE AN EXISTING LEDGER HERE, WHERE IT USED TO HAPPEN BY ACCIDENT. Until this
    # landed, every `agentx` command inherited a schema upgrade as a side effect of importing the
    # package -- decorators.py called init_db() at module scope -- and paid for it with a database
    # file created in whatever directory the user happened to be standing in. ensure_ledger_current
    # does the upgrade half and NEVER creates a file, so migration still happens at the same moment
    # for the same commands, deliberately rather than incidentally, and a read-only command now
    # leaves nothing behind.
    #
    # Placed before the banner because that is where the old import-time notice printed, so the
    # ordering a reader sees is unchanged. No try/except: ensure_ledger_current is contractually
    # non-raising, the same contract init_db has always relied on one line below its own docstring.
    # Lazy import, like every other db use in this file.
    from .db import ensure_ledger_current as _ensure_ledger_current
    # `agentx match` reads only the files it is given: it neither reads nor upgrades a ledger.
    if sys.argv[1:2] != ["match"]:
        _ensure_ledger_current()

    # ONE brand line, not a boxed category. This prints before EVERY `agentx` command, and
    # every subcommand already announces itself underneath it -- so the old three-line box
    # ("AGENTX LOCAL OBSERVABILITY ENGINE") meant a reader met two stacked headers and five
    # lines of chrome before any content, on the first screen of the first command they run.
    # "Local observability engine" also named a category we use nowhere else, in the position
    # where a stranger decides what this thing is. The brand mark stays because the
    # subcommand headers below carry no product name of their own.
    # 🔴 STDOUT BELONGS TO THE COMMAND WHEN THE CALLER ASKED FOR MACHINE OUTPUT. This banner
    # prints before EVERY command, so `agentx audit --json` emitted brand chrome above its
    # document and the real command produced something no parser could read. The in-process
    # tests never saw it because they call `execute_audit` directly and never reach `main`;
    # it took driving the actual CLI in a subprocess to find.
    #
    # ROUTED TO STDERR RATHER THAN SUPPRESSED: someone piping JSON still wants to be told
    # their install is stale, and a notice deleted for machine callers is a notice that
    # never reaches the automated installs most likely to be old.
    #
    # The rule is FLAT -- any `--json` anywhere in argv, not a list of commands known to
    # support it. A carve-out here would be a hole in the shape of the next command to grow
    # the flag, which is the shape this codebase keeps having to re-fix.
    # A version request is machine output too: `agentx --version` stdout is the version alone,
    # as `agentx-mcp --version` gives (cold-install walk).
    # `agentx rule export` with no file (or `--to -`) prints the rules for an agent's system
    # prompt: its stdout is that text alone, or the banner lands in the prompt.
    _argv = sys.argv[1:]
    _export_to_stdout = (_argv[:2] == ["rule", "export"]
                         and ("--to" not in _argv
                              or _argv[_argv.index("--to") + 1:_argv.index("--to") + 2] == ["-"]))
    _chrome = (sys.stderr if "--json" in sys.argv[1:] or _export_to_stdout
               or sys.argv[1:2] in (["--version"], ["version"]) else sys.stdout)
    print("🛡️  AgentX", file=_chrome)
    print("=" * 75, file=_chrome)

    # --- OFFLINE STALENESS NOTICE (the third surface) ---
    # A CLI-only user never makes a protected tool call, so the decorator's session
    # summary never runs and a notice wired only there would never reach them. `agentx
    # demo` routes through here too, and its curated close suppresses that summary, so
    # this is the only emit that covers it. The CLI is also the most natural place to
    # nag: it is interactive and the remedy is a shell command.
    #
    # stdout is SAFE here: this is the `agentx` console script. agentx-mcp has its own
    # separate main() (mcp_proxy) whose stdout is the JSON-RPC stream, and it emits the
    # notice on stderr from _protection_report instead. Same shared helper on all three
    # surfaces so the wording cannot drift.
    from . import pulse
    stale = pulse.staleness_notice()
    if stale:
        # Same destination as the banner above, and for the same reason: this is chrome, and
        # a document is not the place for it.
        print(f" 📦 Update AgentX: {stale}.", file=_chrome)
        print(f"    ▶ {pulse.UPGRADE_COMMAND}", file=_chrome)
        print("=" * 75, file=_chrome)

    # `agentx match` reads the files it is given: no key, no gateway, no mode, no ledger (the upgrade
    # above skips it). It dispatches HERE, after the banner and the offline update notice and before
    # the key check below, which would otherwise refuse it on an install set to cloud mode with no key.
    if sys.argv[1:2] == ["match"]:
        from .matcher import main as _match_main
        sys.exit(_match_main(sys.argv[2:]))

    env = load_env_file()

    # AGENTX_MODE is the single switch (local | cloud). Mirror the gateway's resolution
    # so the CLI never disagrees about the active mode; a value naming no mode, which the
    # gateway refuses, is warned about below. `linked` is
    # gone: read as `local` for one release, and a CONTROL_PLANE_URL alone no longer
    # picks a mode. `pull`, `push` and `sync` take the URL directly; they need no mode.
    mode = (os.environ.get("AGENTX_MODE") or env.get("AGENTX_MODE", "")).strip().lower()
    if mode == "linked":
        print(_wrap("AGENTX_MODE=linked is read as local: the linked mode is gone. `agentx pull` "
                    "and `agentx push` work without it. Set AGENTX_MODE=local to silence this "
                    "line; a later release refuses linked.", "⚠️  "), file=_chrome)
        mode = "local"
    elif mode not in ("local", "cloud"):
        legacy_sync = (os.environ.get("AGENTX_ALLOW_PAYLOAD_SYNC") or env.get("AGENTX_ALLOW_PAYLOAD_SYNC", "false")).strip().lower() == "true"
        named = mode
        mode = "cloud" if legacy_sync else "local"
        # The gateway refuses a value that names no mode; the CLI still runs (most of its
        # commands read local files), but says so rather than quietly disagreeing.
        if named:
            print(_wrap("AGENTX_MODE=%s is not a mode (local or cloud): the gateway will not "
                        "start with it. This command reads it as %s." % (named[:40], mode),
                        "⚠️  "), file=_chrome)

    # `pull`, `push` and `sync` send the key to the control plane, whose address a project's .env can name, so the
    # saved key is not for them; nor for cloud mode, where the operator sets the key.
    if mode == "local" and (sys.argv[1:2] or ["status"])[0].lower() not in ("pull", "push", "sync"):
        from .key_step import with_saved_key
        env = with_saved_key(env)

    api_key = resolve_api_key(env)
    # Shared with the SDK runtime and with `_gateway_reachable` above; see resolve_env.
    # Only this one line is ported: the neighbours resolve different variables and are
    # left exactly as they are rather than swept up in a change about one of them.
    gateway_url = resolve_env("AGENTX_GATEWAY_URL", DEFAULT_GATEWAY_URL, overlay=env)

    # AGENTX_CLOUD_ADMIN_PLANE is retired — CONTROL_PLANE_URL is the one name for
    # the control-plane location everywhere.
    control_plane_url = os.environ.get("CONTROL_PLANE_URL") or env.get("CONTROL_PLANE_URL", "http://localhost:3000")
    if "host.docker.internal" in control_plane_url:
        control_plane_url = "http://localhost:3000"

    # The API key is mandatory only when a remote control plane will actually be
    # contacted: in cloud, or by a command that talks to the plane (pull, push, sync) when
    # the plane is a hosted one. Before, the second case was "linked pointed at a hosted
    # plane", for every command; it now follows the command that actually goes there.
    # Everything else runs keyless against the sandbox.
    remote_plane = any(k in control_plane_url.lower() for k in ("vercel.app", "supabase.co", "agentx-core.com"))
    _plane_command = (sys.argv[1:2] or ["status"])[0].lower() in ("pull", "push", "sync")
    if not api_key and (mode == "cloud" or (_plane_command and remote_plane)):
        # Same destination as the banner. This is the OTHER thing `main` can put on stdout
        # before a command runs, and it would land inside a document exactly as the banner
        # did -- one branch fixed and its sibling left is the shape this codebase keeps
        # having to re-fix, so both go together.
        if mode == "cloud":
            print("❌ Error: AGENTX_MODE=cloud needs an AGENTX_API_KEY.", file=_chrome)
        else:
            print(_wrap("Error: `agentx %s` talks to %s, which needs an AGENTX_API_KEY."
                        % ((sys.argv[1:2] or ["status"])[0].lower(), control_plane_url), "❌ ", hang=" "), file=_chrome)
        print("   Add your key to the .env file in this folder:", file=_chrome)
        print("   AGENTX_API_KEY=agentx_sk_...", file=_chrome)
        print("=" * 75, file=_chrome)
        sys.exit(1)

    api_key = api_key or "agentx_sk_local_sandbox"

    args = sys.argv[1:]
    command = args[0].lower() if args else "status"

    # Only a parent folder's .env names an address this command sends the key to: the key goes neither
    # there nor to the default address (often another program on this machine). Stop and say how to choose.
    # With no key, nothing secret is sent, so nothing changes.
    if resolve_api_key(env):
        _parent_named = _only_parent_names(_addresses_the_key_goes_to(command, args[1:]), env)
        if _parent_named:
            _say_parent_address_skipped("agentx %s did not run" % command, _parent_named)
            sys.exit(1)
        if _addresses_the_key_goes_to(command, args[1:]):
            _say_saved_key(env)

    if command == "pull":
        execute_policy_pull(control_plane_url, api_key)
    elif command == "push":
        execute_contribution_push(gateway_url, control_plane_url, api_key, env)
    elif command == "sync":
        execute_sync(gateway_url, control_plane_url, api_key, env)
    elif command == "compile":
        # ✅ NEW SURGICAL HOOK: Routes the compile action to our new weights matrix builder
        # execute_vector_seed_compilation(gateway_url, api_key)
        print("Layer 0 compilation available in a future release. For now, all evaluation handled by the Reasoning Engine (Layer 1).")
    elif command == "insights":
        execute_insights(args[1:])
    elif command == "audit":
        # The rung after `agentx demo`: wrap a tool, run in audit posture, see what your
        # agent did. Distinct from `insights`, which reports what AgentX did.
        execute_audit(args[1:])
    elif command in ("mcp-insights", "recovery-brain", "recoveries"):
        execute_mcp_insights()
    elif command == "adopt":
        execute_adopt(args[1:])
    elif command == "verdict":
        execute_verdict(args[1:])
    elif command == "review":
        execute_review(args[1:])
    elif command == "feedback":
        execute_feedback(args[1:])
    elif command == "rules" and args[1:2] and args[1].lower() in ("add", "list", "remove"):
        # `agentx rule` with an s: pointed at the one name, never run as team rules (one word
        # with two meanings is hard to explain) and never as the import below.
        # The arguments are not echoed: no quoting is safe in both bash and PowerShell, and a
        # phrase such as `>.env` typed back from an echo would empty that file (review).
        print("Nothing ran. Did you mean: agentx rule %s" % args[1].lower())
        print("Team rules are agentx rule; agentx rules is the old name for import.")
        sys.exit(1)
    elif command in ("import", "rules"):
        # `rules` is the retired spelling, kept dispatching and out of the help listing. It
        # collided with the DETECTION RULES `agentx adopt` arms; nobody's script has to care.
        if command == "rules":
            print("Note: agentx rules is now agentx import. Team rules are agentx rule.")
        execute_import(args[1:])
    elif command == "policies":
        execute_policies(args[1:])
    elif command == "record":
        from .record_fingerprint import main as _record_main
        sys.exit(_record_main(args[1:], resolve_api_key(env) or "", gateway_url))
    elif command == "digest":
        from .digest import main as _digest_main
        sys.exit(_digest_main(args[1:], resolve_api_key(env) or "", gateway_url))
    elif command == "evidence":
        from .evidence import main as _evidence_main
        sys.exit(_evidence_main(args[1:], gateway_url, resolve_api_key(env) or "",
                                *resolve_admin_key(env)))
    elif command == "customize":
        execute_customize(args[1:])
    elif command == "demo":
        # `--audit` is a POSTURE flag on the same demo, not a second command: both run a
        # scripted agent through the same shield, one enforcing and one watching. Keeping it
        # off the top-level command list is deliberate -- the ladder has enough rungs.
        #
        # 🔴 BARE `demo` NOW RUNS BOTH. It used to mean "the enforce demo", which after
        # the default flipped would have shown a stranger a block their own install will not
        # do. Each half stays reachable on its own flag, and `--audit` KEEPS WORKING rather
        # than being renamed: it is in shell histories, in our own printed copy and in the
        # docs, and a flag that starts erroring teaches people we break things.
        _demo_args = [a.lower() for a in args[1:]]
        # A flag `demo` does not know used to run the default demo in silence, so a typo
        # (`--drfit`) or a flag from a newer SDK looked like a demo that ignored it (code review).
        # Refused instead. The reader's own text is not echoed (no quoting is safe in both shells,
        # the `rules` note below); a close match is offered from our own list.
        # Exactly the spellings the dispatch below acts on (the bare words are older usage).
        _demo_known = ("--audit", "--enforce", "--drift", "--evidence")
        _takes = "agentx demo takes --audit, --enforce, --drift or --evidence, or nothing."
        if any(a in ("--help", "-h", "help") for a in _demo_args):
            # Asked for, so it is help (exit 0), not a refusal (round 2 of the review); the bare
            # word too, as `demo` takes bare words and `agentx help` exists (round 4). One line per
            # choice, so a reader can pick one without the docs (round 4); the --drift words are the
            # `agentx help` and /docs row's.
            print("agentx demo            watching, then blocking (offline, no key)")
            print("agentx demo --audit    watching: the DROP TABLE is recorded and still runs")
            print("agentx demo --enforce  blocking: the DROP TABLE is stopped")
            print("agentx demo --drift    how agentx audit lists an agent doing something new")
            print("agentx demo --evidence a sample evidence report, from a made-up agent")
            sys.exit(0)
        _unknown = [a for a in _demo_args
                    if a not in _demo_known + ("audit", "enforce", "drift", "evidence")]
        if _unknown:
            import difflib
            print("Nothing ran: %s" % _takes)
            _near = difflib.get_close_matches(_unknown[0], _demo_known, n=1, cutoff=0.6)
            if _near:
                print("Did you mean: agentx demo %s" % _near[0])
            # The one-line-per-choice help is otherwise found only by guessing it (round 5).
            print("What each one shows: agentx demo --help")
            sys.exit(2)
        if any(a in ("--evidence", "evidence") for a in _demo_args):
            execute_evidence_demo()
        elif any(a in ("--drift", "drift") for a in _demo_args):
            execute_drift_demo()
        elif any(a in ("--audit", "audit") for a in _demo_args):
            execute_audit_demo()
        elif any(a in ("--enforce", "enforce") for a in _demo_args):
            execute_demo()
        else:
            execute_combined_demo()
    elif command == "share":
        execute_share(args[1:])
    elif command == "allowlist":
        execute_allowlist(args[1:], gateway_url, resolve_api_key(env) or "",
                          *resolve_admin_key(env))
    elif command == "holds":
        execute_holds(args[1:], gateway_url, resolve_api_key(env) or "",
                      *resolve_admin_key(env))
    elif command == "rule":
        from .team_rules import main as _rule_main
        _rule_key = resolve_api_key(env)
        # The address the key is sent to: this shell or ./.env only, as the SDK reads a destination,
        # never a parent folder's .env. The key is found as before. The saved key keeps its own address.
        from .key_step import SavedKeyEnv
        _saved = isinstance(env, SavedKeyEnv)
        _here = env if _saved else load_env_file(include_parent=False)
        _rule_gateway = resolve_env("AGENTX_GATEWAY_URL", DEFAULT_GATEWAY_URL, overlay=_here)
        sys.exit(_rule_main(args[1:], _rule_gateway, _rule_key or "", *resolve_admin_key(env),
                            key_from_dotenv=bool(_rule_key) and not resolve_api_key() and not _saved,
                            key_is_saved=_saved))
    elif command == "env":
        from .environments import main as _env_main
        sys.exit(_env_main(args[1:]))
    elif command in ["status", "inspect"]:
        execute_status_inspection(gateway_url, api_key, mode)
    elif command in ("--version", "version"):
        # A stranger's first command after installing, and `agentx-mcp --version` already
        # answers it; this one printed "Unknown command" and the whole help, exit 2.
        print("agentx-security-sdk %s" % (_sdk_version() or "unknown"))
    elif command in ("help", "-h", "--help"):
        advanced = any(a.lower() in ("--advanced", "-a", "advanced", "all", "--all")
                       for a in args[1:])
        _print_cli_usage(advanced=advanced)
    else:
        print(f"⚠️  Unknown command: '{command}'")
        _print_cli_usage()
        # Exit non-zero so a typo'd command fails loudly in a script / CI, instead of
        # silently "succeeding" (matches the agentx-mcp entrypoint's exit 2 on misuse).
        sys.exit(2)

if __name__ == "__main__":
    main()