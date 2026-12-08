"""Run the quantum-attacker simulator.

python -m simulator --all                     every attack, PQ off and PQ on
python -m simulator --mode replay --pq on     one attack in one setting
"""

import argparse

from simulator.attacks import ATTACKS, AttackResult

MODE_WIDTH = 28
OUTCOME_WIDTH = 18


def run_selected(modes: list[str], settings: list[bool]) -> list[AttackResult]:
    """Run each chosen attack in each chosen setting."""
    return [ATTACKS[mode](pq_enabled) for mode in modes for pq_enabled in settings]


def print_table(results: list[AttackResult]) -> None:
    """Print one row per attack with the PQ-off and PQ-on outcomes side by side."""
    by_mode: dict[str, dict[bool, AttackResult]] = {}
    for result in results:
        by_mode.setdefault(result.mode, {})[result.pq_enabled] = result
    print(f"{'attack':<{MODE_WIDTH}}{'PQ off':<{OUTCOME_WIDTH}}{'PQ on':<{OUTCOME_WIDTH}}")
    print("-" * (MODE_WIDTH + 2 * OUTCOME_WIDTH))
    for mode, settings in by_mode.items():
        cells = [settings[pq].outcome.value if pq in settings else "-" for pq in (False, True)]
        print(f"{mode:<{MODE_WIDTH}}{cells[0]:<{OUTCOME_WIDTH}}{cells[1]:<{OUTCOME_WIDTH}}")


def print_details(results: list[AttackResult]) -> None:
    """Print what happened in each run."""
    for result in results:
        setting = "PQ on" if result.pq_enabled else "PQ off"
        print(f"\n{result.mode} ({setting}): {result.outcome.value}. {result.summary}")
        for detail in result.details:
            print(f"  - {detail}")


def main() -> None:
    """Parse the options, run the attacks and print the results."""
    parser = argparse.ArgumentParser(prog="simulator", description=__doc__)
    parser.add_argument("--all", action="store_true", help="run every attack in both settings")
    parser.add_argument("--mode", choices=sorted(ATTACKS), help="run one attack")
    parser.add_argument("--pq", choices=["on", "off", "both"], default="both")
    arguments = parser.parse_args()
    if not arguments.all and arguments.mode is None:
        parser.error("choose --all or --mode")

    modes = list(ATTACKS) if arguments.all else [arguments.mode]
    settings = {"off": [False], "on": [True], "both": [False, True]}[arguments.pq]
    results = run_selected(modes, settings)
    print_table(results)
    print_details(results)


if __name__ == "__main__":
    main()
