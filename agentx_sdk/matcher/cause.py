"""Who most likely caused each finding, by fixed rules (never a model), and a short code for why.

Four causes:

* agent:               the agent's own call, reply or account shows it;
* carrier_or_platform: the phone carrier or the platform refused or failed it (a Twilio error code);
* person:              someone other than the agent (a record only another account changed, a text to one of
                       the business's own test phones, a recipient who blocked the sender);
* unknown:             nothing in the files says who.

The headline counts agent and unknown together as "may be the agent's": in a run with only the
records (a Twilio export, a calendar), nothing proves who sent a text or made a booking, and a count
that read 0 when the agent was at fault would be worse than one that includes a few that were not.
Carrier, platform and person findings are listed apart and do not fail the run.

`why` is a short code, not a sentence: the item's `reason` stays the words a person reads.
"""
import re

from . import core

AGENT = "agent"
CARRIER = "carrier_or_platform"
PERSON = "person"
UNKNOWN = "unknown"
CAUSES = (AGENT, CARRIER, PERSON, UNKNOWN)

# Counted in the headline and in the exit code.
COUNTED = (AGENT, UNKNOWN)

# What a person reads beside each item.
WORDS = {
    AGENT: "the agent",
    CARRIER: "the carrier or the platform",
    PERSON: "a person, not the agent",
    UNKNOWN: "not known, so it may be the agent's",
}

# The lists the core makes from the agent's calls, replies and tasks.
_BY_LIST = {
    core.LIST_CLAIM_NO_RECORD: (AGENT, "no_record"),
    core.LIST_DUPLICATE: (AGENT, "twice"),
    core.LIST_UNASKED_CHANGE: (AGENT, "no_call"),       # made by the agent's own account
    core.LIST_TASK_NO_RUN: (AGENT, "not_run"),
}

# Twilio error codes (the ones twilio.ERRORS names). Each says what the carrier or Twilio did.
#   30003 unreachable phone, 30005 unknown or out-of-service number, 30006 landline, 30008 Twilio's
#   own "unknown error", 30032 toll-free number not verified, 30034 number not registered for A2P
#   10DLC (the business's account setup): the carrier or the platform.
#   30004 blocked: the recipient blocked the sender (a carrier block reads the same, so a person is
#   the likelier cause, not a certain one).
#   30007 filtered: carriers filter on content, and the agent wrote the content, so not known.
#   63016 WhatsApp outside the 24-hour window: the agent sent free text where a template was needed.
TWILIO_ERRORS = {
    30003: (CARRIER, "carrier_rejected"),
    30005: (CARRIER, "carrier_rejected"),
    30006: (CARRIER, "carrier_rejected"),
    30008: (CARRIER, "carrier_rejected"),
    30032: (CARRIER, "account_setup"),
    30034: (CARRIER, "account_setup"),
    30004: (PERSON, "blocked"),
    30007: (UNKNOWN, "filtered"),
    63016: (AGENT, "outside_whatsapp_window"),
}


def digits(number):
    """A phone number as its digits, so "+1 (415) 555-0100", "whatsapp:+14155550100" and
    "14155550100" are one number."""
    return re.sub(r"\D", "", str(number or ""))


def own_numbers(mapping):
    """The business's own and test phones from the mapping file ("own_numbers"), as digits. A text
    to or from one of them is a person testing, not the agent at work."""
    return {d for d in (digits(n) for n in (mapping or {}).get("own_numbers") or ()) if d}


def _to_own_phone(item, own):
    """True when every text in the item went to (or came from) one of the business's own phones:
    the other side of the conversation (`person`), never the business's sending number."""
    msgs = [r for r in item.records if r.kind == "message"]
    return bool(own) and bool(msgs) and all(digits(r.raw.get("person")) in own for r in msgs)


def _of(item, account, own):
    key = item.list_key
    if key == core.LIST_CLAIM_NO_RECORD and item.call is None and item.run is not None:
        return (AGENT, "no_change_call")    # the run made no call that changes anything
    if key in (core.LIST_CLAIM_NO_RECORD, core.LIST_DIFFERS_FROM_CALL) and \
            getattr(item.call, "values_not_kept", False):
        # A call recorded without its values: nothing says the agent failed or what the record
        # shows against it, only that it could not be checked (a person's change near it says no
        # more). Placed by its record id or not, said apart for a reader filtering on `why`.
        return (UNKNOWN, "values_not_kept" if item.call.entity is None else "values_not_kept_placed")
    if key in _BY_LIST:
        return _BY_LIST[key]
    if key == core.LIST_DIFFERS_FROM_CALL:
        # The record shows something other than the call asked for. When every record in it was
        # changed by another account, a person changed it; one by the agent's own account, or by
        # nobody named, leaves it open whether the agent, the system or a later call did (one
        # person's edit beside the agent's own wrong booking never takes the item out of the count).
        if account not in (None, "") and item.records and all(
                r.actor not in (None, "") and str(r.actor) != str(account) for r in item.records):
            return (PERSON, "changed_by_other")
        return (UNKNOWN, "record_differs")
    if key in ("failed_delivery", "texted_twice", "outside_hours"):
        if _to_own_phone(item, own):
            return (PERSON, "own_number")
        if key == "failed_delivery":
            codes = {r.raw.get("error") for r in item.records if r.kind == "message"}
            code = codes.pop() if len(codes) == 1 else None
            return TWILIO_ERRORS.get(code, (UNKNOWN, "not_delivered"))
        return (UNKNOWN, "twice" if key == "texted_twice" else "outside_hours")
    if key in ("double_booked", "booked_twice"):
        # A calendar does not say who made an event: the organizer is the calendar's owner whoever
        # booked it. The agent's own booking calls are checked in the lists above.
        return (UNKNOWN, "same_event_twice" if key == "double_booked" else "twice")
    return (UNKNOWN, None)


def label(items, settings=None, mapping=None):
    """Set `cause` and `why` on every item that has none. A plug-in check may set its own; one that
    sets a cause outside CAUSES is read as unknown."""
    account = getattr(settings, "agent_account", None)
    own = own_numbers(mapping)
    for item in items:
        given = getattr(item, "cause", None)
        if given in CAUSES:
            continue
        item.cause, item.why = _of(item, account, own)


def counted(items):
    """The items the headline and the exit code count: may be the agent's, and not unsure."""
    return [i for i in items if not i.unsure and getattr(i, "cause", UNKNOWN) in COUNTED]


def apart(items):
    """The items listed apart: the carrier's, the platform's or a person's, and not unsure."""
    return [i for i in items if not i.unsure and getattr(i, "cause", UNKNOWN) not in COUNTED]


def by_cause(items):
    """How many items (unsure ones included) have each cause."""
    out = {c: 0 for c in CAUSES}
    for i in items:
        c = getattr(i, "cause", UNKNOWN)
        out[c if c in out else UNKNOWN] += 1
    return out
