"""Checks of the ProVerif model. ProVerif itself runs in the Docker image and in CI."""

import shutil

import pytest

from proverif.run_models import VARIANTS, build_model_text, run_all, verdict_for


def test_every_mutation_applies_cleanly() -> None:
    # Every replacement must match the real model exactly, or the mutation is meaningless.
    for variant in VARIANTS:
        text = build_model_text(variant)
        if variant.replacements:
            assert text != build_model_text(VARIANTS[0])


def test_verdict_parsing() -> None:
    lines = [
        "RESULT not attacker(secret_from_alice[]) is true.",
        "RESULT not event(BobConfirmed(t)) is false.",
        "RESULT inj-event(X(t)) ==> inj-event(Y(t)) cannot be proved.",
    ]
    assert verdict_for(lines, "attacker(secret_from_alice") == "true"
    assert verdict_for(lines, "not event(BobConfirmed") == "false"
    assert verdict_for(lines, "inj-event(X") == "cannot be proved"
    assert verdict_for(lines, "absent") == "missing"


@pytest.mark.skipif(shutil.which("proverif") is None, reason="ProVerif runs in the Docker image")
def test_proverif_expected_results() -> None:
    failures = [result for result in run_all() if not result.passed]
    assert failures == []
