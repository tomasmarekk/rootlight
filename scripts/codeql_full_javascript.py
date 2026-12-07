#!/usr/bin/env python3
"""Evaluate disjoint sets of queries over one complete CodeQL database."""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess


QUERY_COUNT = 105
SHARED_BATCH_COUNT = 8
# Each of these occupied its previous runner until the job timed out.
ISOLATED_QUERIES = (
    "Performance/PolynomialReDoS.ql",
    "Security/CWE-078/IndirectCommandInjection.ql",
    "Security/CWE-078/UnsafeShellCommandConstruction.ql",
    "Security/CWE-094/UnsafeCodeConstruction.ql",
    "Security/CWE-730/RegExpInjection.ql",
    "Security/CWE-915/PrototypePollutingAssignment.ql",
)
BATCHES = tuple(range(SHARED_BATCH_COUNT + len(ISOLATED_QUERIES)))
RUN_INFO = re.compile(r"run-info-[0-9.]+\.yml")
CATEGORY = "/scope:full/language:javascript-typescript"


def query_batches(codeql: Path) -> list[dict[Path, Path]]:
    published = codeql.parent / "qlpacks/codeql/javascript-queries"
    [extended] = published.glob("*/codeql-suites/javascript-security-extended.qls")
    default = extended.with_name("javascript-code-scanning.qls")
    resolved = json.loads(subprocess.check_output(
        [codeql, "resolve", "queries", "--format=json", default, extended],
    ))
    if len(resolved) != QUERY_COUNT or len(set(resolved)) != QUERY_COUNT:
        raise ValueError(f"unexpected number of unique complete-source queries: {len(set(resolved))}")
    pack = extended.parent.parent
    # Independent evaluators must agree on batch membership even if resolution order differs.
    by_name = {Path(path).relative_to(pack).as_posix(): Path(path) for path in resolved}
    if not set(ISOLATED_QUERIES) <= by_name.keys():
        raise ValueError("a separately scheduled query is missing from the complete suite")
    isolated = [[by_name.pop(name)] for name in ISOLATED_QUERIES]
    queries = [by_name[name] for name in sorted(by_name)]
    groups = [queries[index::SHARED_BATCH_COUNT] for index in range(SHARED_BATCH_COUNT)] + isolated
    return [
        {
            query: Path("codeql/javascript-queries") / query.relative_to(pack).with_suffix(".bqrs")
            for query in group
        }
        for group in groups
    ]


def result_paths(root: Path, expected: set[Path]) -> set[Path]:
    files = {path.relative_to(root) for path in root.rglob("*") if path.is_file()}
    run_info = files - expected
    if not expected <= files or len(run_info) != 1:
        raise ValueError(f"incomplete or unexpected query outputs under {root}")
    [info] = run_info
    if info.parent != Path(".") or RUN_INFO.fullmatch(info.name) is None:
        raise ValueError(f"unexpected evaluator metadata: {info}")
    return files


def evaluate(codeql: Path, database: Path, destination: Path, database_id: str, index: int, ram: int) -> None:
    options = query_batches(codeql)[index]
    print(f"Evaluating {len(options)} of {QUERY_COUNT} queries in batch {index} with {ram} MiB", flush=True)
    subprocess.run(
        [
            codeql, "database", "run-queries", "--threads=4", f"--ram={ram}", "--expect-discarded-cache",
            "--min-disk-free=1024", "-v", database, *options,
        ],
        check=True,
    )
    results = database / "results"
    result_paths(results, set(options.values()))
    destination.mkdir()
    (destination / "origin.json").write_text(
        json.dumps({"batch": index, "database_artifact": database_id}) + "\n", encoding="utf-8"
    )
    shutil.move(results, destination / "results")


def assemble(codeql: Path, database: Path, source: Path, database_id: str, output: Path) -> None:
    options = query_batches(codeql)
    result_root = database / "results"
    seen = set()
    for batch in sorted(source.iterdir()):
        origin = json.loads((batch / "origin.json").read_bytes())
        index = origin.get("batch")
        if type(index) is not int or index not in BATCHES or index in seen:
            raise ValueError("unexpected or repeated query batch")
        if origin.get("database_artifact") != database_id:
            raise ValueError("query batch was evaluated against a different database artifact")
        results = batch / "results"
        for path in sorted(result_paths(results, set(options[index].values()))):
            target = result_root / path
            if target.exists():
                raise ValueError(f"repeated evaluator output: {path}")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(results / path, target)
        seen.add(index)
    if seen != set(BATCHES):
        raise ValueError("missing complete-source query batches")
    output.parent.mkdir(exist_ok=True)
    # CodeQL 2.27.2 fails to export file coverage with grouped rules from multiple query runs.
    subprocess.run(
        [
            codeql, "database", "interpret-results", "--threads=4",
            "--format=sarifv2.1.0", "--print-diagnostics-summary", "--print-metrics-summary",
            "--sarif-add-baseline-file-info", "--no-sarif-group-rules-by-pack",
            "--sarif-include-query-help=always", "--sublanguage-file-coverage",
            "--sarif-include-diagnostics", f"--sarif-category={CATEGORY}",
            f"--output={output}", database,
        ],
        check=True,
    )
    print(f"Interpreted all {QUERY_COUNT} JavaScript/TypeScript queries in one analysis.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--codeql", type=Path, required=True)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--database-artifact", required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    worker = commands.add_parser("evaluate")
    worker.add_argument("--batch", type=int, choices=BATCHES, required=True)
    worker.add_argument("--ram", type=int, required=True, help="evaluator memory budget in MiB")
    worker.add_argument("--output", type=Path, required=True)
    collector = commands.add_parser("assemble")
    collector.add_argument("--input", type=Path, required=True)
    collector.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if re.fullmatch(r"[1-9][0-9]*", args.database_artifact) is None:
        parser.error("invalid database artifact identity")
    if args.command == "evaluate":
        evaluate(args.codeql, args.database, args.output, args.database_artifact, args.batch, args.ram)
    else:
        assemble(args.codeql, args.database, args.input, args.database_artifact, args.output)


if __name__ == "__main__":
    main()
