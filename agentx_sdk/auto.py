"""`import agentx_sdk.auto`: the one-line form of `agentx_sdk.instrument()`, for an app whose start
command you cannot change (a Docker image, a serverless function). Put it before the app's own
imports; it arms every target, and each is patched when the app imports it."""
from .instrumentation import instrument as _instrument

_instrument()
