"""Sentinel — Stage 1: security foundation (simulation only).

Stage 1 implements a default-deny policy evaluator and a *simulated* repair
broker.  It contains no executor capable of live host mutation and confers no
privileged authority: every piece of "trusted" state used here is synthetic and
explicitly labelled as simulated.
"""

__version__ = "0.1.0"

#: Banner text printed by every user-facing entry point.
SIMULATION_BANNER = (
    "SENTINEL STAGE 1 - SIMULATION ONLY - synthetic trusted state, "
    "no privileged authority, no live host mutation"
)
