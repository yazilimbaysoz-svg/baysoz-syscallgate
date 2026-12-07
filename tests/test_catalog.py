"""Catalog integrity tests for baysoz-syscallgate — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import re

from baysoz_syscallgate import catalog
from baysoz_syscallgate.model import Severity

_NAME = re.compile(r"^_?[a-z][a-z0-9_]*$")


def test_catalog_is_non_trivial() -> None:
    entries = catalog.catalog()
    assert len(entries) >= 50
    assert len(catalog.categories()) >= 5


def test_catalog_names_are_well_formed() -> None:
    for name in catalog.catalog():
        assert _NAME.match(name), name


def test_catalog_lookup_and_miss() -> None:
    assert catalog.lookup("bpf") is not None
    assert catalog.lookup("bpf").severity is Severity.CRITICAL
    assert catalog.lookup("not_a_syscall") is None


def test_dangerous_names_are_sorted() -> None:
    names = list(catalog.dangerous_names())
    assert names == sorted(names)


def test_categories_cover_every_entry() -> None:
    grouped = catalog.categories()
    members = {name for names in grouped.values() for name in names}
    assert members == set(catalog.catalog())


def test_every_risk_has_rationale() -> None:
    for name, risk in catalog.catalog().items():
        assert risk.rationale, name
        assert risk.category, name
        assert isinstance(risk.severity, Severity)
