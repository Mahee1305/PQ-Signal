"""Run the ProVerif model and its mutations, and check every result.

    python -m proverif.run_models

Besides the real model, two deliberately weakened "mutations" are checked.
Each must make ProVerif FIND AN ATTACK; that shows the queries really
depend on the parts that were removed, so a "true" is not a vacuous result.

* no-ss3: Bob's first step without SS3. An attacker who impersonates Alice
  (using her classical keys) can then read Bob's reply and confirm the session.
* no-ct2: CT2 is encapsulated to Bob's PQ prekey instead of his ML-KEM
  identity key, so nothing depends on the identity key any more. With Bob's
  PQ prekey compromised, an attacker can then impersonate Bob to Alice and
  read her first message.

The mutations are generated from handshake.pv by exact text replacements, so
they can never drift out of sync with the real model.
"""

import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

MODEL_PATH = Path(__file__).parent / "handshake.pv"
PROVERIF_TIMEOUT_SECONDS = 600
RESULT_PREFIX = "RESULT "


@dataclass(frozen=True)
class Expectation:
    """One query result we expect: the text identifying the query and its verdict."""

    description: str
    query_text: str
    verdict: str  # "true": the property holds; "false": ProVerif found an attack / trace


@dataclass(frozen=True)
class ModelVariant:
    """The real model or a mutation: replacements to apply, and what ProVerif must say."""

    name: str
    replacements: tuple[tuple[str, str, int], ...]  # (old text, new text, expected count)
    expectations: tuple[Expectation, ...]


@dataclass(frozen=True)
class CheckResult:
    """The outcome of one expectation."""

    variant: str
    description: str
    expected: str
    actual: str

    @property
    def passed(self) -> bool:
        return self.expected == self.actual


VARIANTS = (
    ModelVariant(
        name="handshake",
        replacements=(),
        expectations=(
            Expectation("Alice's first message stays secret", "attacker(secret_from_alice", "true"),
            Expectation("Bob's first reply stays secret", "attacker(secret_from_bob", "true"),
            Expectation(
                "Bob confirms Alice => Alice confirmed (injective)",
                "inj-event(BobConfirmed",
                "true",
            ),
            Expectation(
                "Alice accepts Bob => Bob replied (injective)", "inj-event(AliceAcceptedBob", "true"
            ),
            Expectation("reachable: Bob confirms Alice", "not event(BobConfirmed", "false"),
            Expectation("reachable: Alice accepts Bob", "not event(AliceAcceptedBob", "false"),
        ),
    ),
    ModelVariant(
        name="mutation no-ss3",
        replacements=(
            (
                "let step = (rb_pub, ss_kem, ss3, ct_kem, ct3, kempk_of(ikk_a)) in",
                "let step = (rb_pub, ss_kem, ct_kem, ct3, kempk_of(ikk_a)) in",
                1,
            ),
            (
                "let step = (rb_pub, ss_kem, ss3, ct_kem, ct3, ikk_a_pub) in",
                "let step = (rb_pub, ss_kem, ct_kem, ct3, ikk_a_pub) in",
                1,
            ),
        ),
        expectations=(
            Expectation("attack: Bob's reply leaks", "attacker(secret_from_bob", "false"),
            Expectation("attack: impostor confirmed", "inj-event(BobConfirmed", "false"),
        ),
    ),
    ModelVariant(
        name="mutation no-ct2",
        replacements=(
            ("let ct2 = kemenc(ikk_b_pub, ss2) in", "let ct2 = kemenc(pq_prekey, ss2) in", 1),
            ("let ss2 = kemdec(ikk_b, ct2) in", "let ss2 = kemdec(pq_sk_b, ct2) in", 1),
        ),
        expectations=(
            Expectation("attack: Alice's message leaks", "attacker(secret_from_alice", "false"),
            Expectation("attack: fake Bob accepted", "inj-event(AliceAcceptedBob", "false"),
        ),
    ),
)


def build_model_text(variant: ModelVariant) -> str:
    """Apply a variant's replacements to the real model, checking each one applies."""
    text = MODEL_PATH.read_text()
    for old, new, expected_count in variant.replacements:
        found = text.count(old)
        if found != expected_count:
            raise ValueError(f"{variant.name}: expected {expected_count} of {old!r}, found {found}")
        text = text.replace(old, new)
    return text


def run_proverif(model_text: str) -> list[str]:
    """Run ProVerif on a model and return its RESULT lines."""
    executable = shutil.which("proverif")
    if executable is None:
        raise FileNotFoundError("proverif is not installed (use the Docker image)")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "model.pv"
        path.write_text(model_text)
        completed = subprocess.run(  # noqa: S603  (fixed executable, our own file)
            [executable, str(path)],
            capture_output=True,
            text=True,
            timeout=PROVERIF_TIMEOUT_SECONDS,
            check=False,
        )
    return [line for line in completed.stdout.splitlines() if line.startswith(RESULT_PREFIX)]


def verdict_for(result_lines: list[str], query_text: str) -> str:
    """The verdict of the query mentioning `query_text`: true, false or cannot be proved."""
    for line in result_lines:
        if query_text in line:
            if line.endswith("is true."):
                return "true"
            if line.endswith("is false."):
                return "false"
            return "cannot be proved"
    return "missing"


def run_all() -> list[CheckResult]:
    """Run every variant and compare each result with its expectation."""
    results = []
    for variant in VARIANTS:
        lines = run_proverif(build_model_text(variant))
        for expectation in variant.expectations:
            results.append(
                CheckResult(
                    variant=variant.name,
                    description=expectation.description,
                    expected=expectation.verdict,
                    actual=verdict_for(lines, expectation.query_text),
                )
            )
    return results


def main() -> int:
    """Print a results table. Exit code 1 if any result differs from what is expected."""
    results = run_all()
    for result in results:
        mark = "ok  " if result.passed else "FAIL"
        print(
            f"{mark} {result.variant:<18} {result.description:<52} "
            f"expected {result.expected:<6} got {result.actual}"
        )
    return 0 if all(result.passed for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
