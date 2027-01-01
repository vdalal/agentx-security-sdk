__version__ = "0.6.6"
# 0.6.6: every `agentx` command finds the key `agentx run` saved, and says which key is in use; an Enter
# pressed before a question no longer answers it; the closing summary says when a held call was approved.
# 0.6.5: each conversation is checked on its own inside `turn()`; the commands you type wait for a slow
# gateway; `new_session()` is the new name of `start_secure_session()`; `agentx rule` no longer sends the
# key to an address from a `.env` one folder up.
# 0.6.4: `agentx run` sees the frameworks' own tools, offers a free key (`agentx key`), and fails a CI
# job on a catch (`--fail-on-catch`); each checked call's outcome reaches the gateway; `watch` is audit.
# 0.6.3: `task()` and `reply()` are removed (`turn()` replaces them); the session summary and the
# line after a narrowed retry say caught, steered and recorded.
# 0.6.2: the free check stops a read that returns a sensitive identifier and blanks the identifier
# columns of a one-row `SELECT *` peek; the gateway's `columns_to_blank` is honoured by name.
# 0.6.1: `agentx match --from-sdk` reads the TypeScript SDK's run file by default, and
# `rules_for_agent()` tells the agent its team rules.
# 0.6.0, not 0.5.16: `agentx run` records an agent with no code change, and every call now
# names its turn. A new way in is worth the signal a minor number gives. 0.5.16 was never
# published. A pin like `~=0.5.14` stays on 0.5.x and will not take this release; `>=0.5.14`
# (agentx-mcp's floor) does.
# 🔴 0.5.0, NOT 0.4.32, BECAUSE THE DEFAULT POSTURE FLIPPED. A keyless install that upgrades
# across this line goes from blocking every catch to recording it and letting the call run.
# No API changed, so a patch number would have been "honest" and would have told an
# upgrading operator nothing; the minor bump is the one signal read without a changelog.
# (0.4.32 was cut in the tree and never published, so the number was free.)
# ISO date that drives the OFFLINE staleness notice (pulse.staleness_notice): an old
# install nags ITSELF to upgrade with no network call, because pip cannot declare a
# minimum version of the leaf package and so nothing else can reach a pinned install.
# The BUILD stamps the upload day into the package (build_stamp.py), so this in-tree
# value is never hand-edited and does not move with __version__; it is only the
# default a source checkout reads, and what the staleness tests read.
__released__ = "2026-12-31"

# The rule "never ship SDK source under a version that is ALREADY published" still
# stands; what is gone is the hand-maintained `__published__` constant that used to
# claim to enforce it. It required a manual edit at `twine upload` time, that edit was
# missed every single time, and a marker that lags is worse than no marker: the gate
# read GREEN while the invariant was broken. Verified twice -- 0.4.18 vs a live 0.4.19,
# then 0.4.20 vs a live 0.4.21 with nine SDK commits stacked on top of it.
#
# This test file ships INSIDE the sdist, so an in-tree gate cannot ask PyPI what is
# actually live without making a user's own `pytest` hit the network. That is why the
# stale hand-maintained constant was the only in-tree option, and why the honest move is
# to stop pretending it is a gate. The rule is now PROCEDURAL, checked at publish time:
#
# ▶ Before `twine upload`, confirm THIS version is not already live. Ask about the exact
#   version, never the top-level index: `/pypi/<pkg>/json` is CDN-cached and has reported a
#   stale `info.version` for long enough to wave through an upload of a version that already
#   existed. The per-version endpoint is not cached the same way.
#
#   🔴 FOUR OUTCOMES, NOT TWO, AND CONFLATING THEM IS THE WHOLE POINT: free, taken,
#   "could not ask", and "your date constant lags". A first cut of this instruction said "a
#   404 means the number is free" over a bare urlopen -- but urlopen raises on a 404 AND on a
#   DNS failure, a proxy block or a timeout, so any network hiccup read as permission to
#   upload. Same fail-open direction as the cached index it replaced: every failure looks like
#   good news.
#
#   ⚠️ THE FOURTH ARRIVED AFTER THIS BLOCK WAS WRITTEN AND THE BLOCK STILL SAID THREE,
#   which is the defect the gate itself exists to prevent: an operator following the
#   instruction next to `__released__` would have met an undocumented `exit 3` from the one
#   step whose entire design rule is that outcomes must not be conflated. Exit 3 refuses the
#   publish when the date below is too far behind the upload day, because that date is what
#   a user's install measures its own age against.
#
#   🔴 IT IS A WINDOW, NOT AN EQUALITY. The date may lag the upload by up to
#   MAX_RELEASED_LAG_DAYS and may never be in the future. Equality refused builds that would
#   have behaved correctly -- a one-day lag leaves a fresh install at age=1 against a
#   threshold of 7 -- and made every publish carry a hand edit whose only purpose was to
#   satisfy the gate. The window may NOT be as wide as the staleness threshold itself: a lag
#   eats a new installer's grace period day for day.
#
#     py scripts/check_pypi_version_free.py
#     # 0 = free, 1 = taken, 2 = could not ask, 3 = __released__ is stale or in the future
#
#   It reads __version__ from this file rather than restating it, so it cannot go stale the
#   way the retired __published__ marker did.

from .decorators import (
    agentx_protect,
    record_spend,
    new_session,
    start_secure_session,
    reset_strike_state,
    is_block,
    is_unconfirmed,
    AgentXBlock,
    AgentXSecurityBlock,
    AgentXCircuitBreakerTripped,
    AgentXPolicyLoadError,
    AgentXUnconfirmed,
    AgentXUnconfirmedError,
)
from .client import AgentXClient
# A key chosen per call, for one process serving many customers (envfile.py).
from .envfile import use_key, AgentXKeyError
# What the agent was asked and said, kept on this machine for `agentx match` (runs.py).
from .runs import turn, Turn
# Tool calls checked and recorded with no decorator (instrumentation.py); `agentx run` arms it.
from .instrumentation import instrument
# The team rules as text for the agent's instructions (team_rules.py).
from .team_rules import rules_for_agent

__all__ = [
    "turn",
    "Turn",
    "instrument",
    "rules_for_agent",
    "agentx_protect",
    "AgentXClient",
    "use_key",
    "AgentXKeyError",
    "record_spend",
    "new_session",
    "start_secure_session",
    "reset_strike_state",
    "is_block",
    "is_unconfirmed",
    "AgentXBlock",
    "AgentXSecurityBlock",
    "AgentXCircuitBreakerTripped",
    "AgentXPolicyLoadError",
    "AgentXUnconfirmed",
    "AgentXUnconfirmedError",
]