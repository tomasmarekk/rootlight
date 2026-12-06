#!/usr/bin/env python3
"""Split the measured slow Intel service tests from the workspace test run."""

import argparse
import subprocess


SERVICE_TESTS = (
    "fresh_projection_capacity_tests::earlier_document_footprint_refusal_preserves_actual_expanded_native_sources",
    "fresh_projection_capacity_tests::explicit_deep_and_custom_limits_keep_their_real_refusal",
    "fresh_projection_capacity_tests::generated_physical_make_and_erlang_sources_survive_fresh_capacity_lifecycle",
    "fresh_projection_capacity_tests::native_fresh_projection_preserves_exact_sources_under_the_same_ceiling",
    "tests::typescript_source_shapes::anonymous_type_members_survive_project_merge_edits_and_durable_reopen",
)


def test_filters() -> tuple[list[str], list[str]]:
    selected = ["--exact", *SERVICE_TESTS]
    remaining = ["--exact"]
    for name in SERVICE_TESTS:
        remaining.extend(("--skip", name))
    return selected, remaining


def run_service_tests(command: list[str]) -> None:
    expected = {f"test {name} ... ok" for name in SERVICE_TESTS}
    completed = set()
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, encoding="utf-8") as cargo:
        for line in cargo.stdout:
            print(line, end="", flush=True)
            result = line.rstrip()
            if result in expected:
                if result in completed:
                    raise ValueError(f"duplicate Intel service test result: {result}")
                completed.add(result)
        if cargo.wait():
            raise SystemExit(cargo.returncode)
    if expected != completed:
        missing = "\n".join(sorted(expected - completed))
        raise ValueError(f"Intel service tests did not all run successfully:\n{missing}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("partition", choices=("service", "workspace"))
    args = parser.parse_args()
    command = ["cargo", "test", "--workspace", "--all-features", "--locked"]
    selected, remaining = test_filters()
    if args.partition == "service":
        run_service_tests([*command, "--lib", "--", "--color", "never", *selected])
    else:
        subprocess.run([*command, "--", *remaining], check=True)


if __name__ == "__main__":
    main()
