"""Sentinel Stage 2 containment prototype.

This package is deliberately separate from :mod:`sentinel`.  The Stage 1
``src/sentinel`` AST trip-wire still guarantees that the simulation broker and
fixtures have no process, network or write primitives.  Stage 2 code here is
the thin, trusted launcher and in-sandbox probe used to exercise real kernel
controls (namespaces, Landlock, seccomp and descriptor hygiene) around a fixed
test payload.

The unprivileged bubblewrap proof is not a substitute for the production
account/systemd/AppArmor deployment artifacts under ``deploy/`` and must not
be described as one.  See ``docs/containment.md``.
"""
from __future__ import annotations

PACKAGE_BANNER = "SENTINEL STAGE 2 - CONTAINMENT PROTOTYPE (NOT PRODUCTION / NO LIVE HOST)"
