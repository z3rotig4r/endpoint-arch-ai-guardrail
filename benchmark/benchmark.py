#!/usr/bin/env python3
"""
Benchmark runner for experiment_v2.

For each (arch, N, repeat) combination:
  - Spins up the compose stack
  - Waits for all client/node containers to finish
  - Collects Docker CPU/memory stats via Docker SDK
  - Computes P50/P95/P99 from result JSONL files
  - Appends one row per run to results/benchmark_raw.csv
  - Prints a summary table when done

Usage:
  pip install -r requirements.txt
  python benchmark.py [--n 10 50 100] [--repeats 3] [--queries 200]
"""
import argparse
import csv
import json
import os
import subprocess
import sys
import time
import statistics
from datetime import datetime
from pathlib import Path

import docker

BASE_DIR   = Path(__file__).parent.parent
RESULTS    = BASE_DIR / "results"
CSV_OUT    = RESULTS / "benchmark_raw.csv"
JWT_SECRET = os.environ.get("JWT_SECRET", "experiment-secret-key-2026")

CSV_HEADERS = [
    "arch", "N", "repeat", "run_id",
    "p50_ms", "p95_ms", "p99_ms", "mean_ms",
    "block_rate",
    "worker_cpu_pct_mean", "worker_mem_mb_mean",
    "timestamp",
]


def run_cmd(cmd: list[str], check=True, capture=False) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, check=check, cwd=BASE_DIR,
        capture_output=capture, text=True,
    )


def compose_file(arch: str) -> list[str]:
    return ["-f", f"docker-compose.arch-{arch.lower()}.yml"]


def stack_down(arch: str):
    run_cmd(
        ["docker", "compose"] + compose_file(arch) + ["down", "--remove-orphans", "-v"],
        check=False,
    )


def wait_containers_done(client: docker.DockerClient, run_id: str, timeout: int = 600):
    """Poll until all containers whose name contains run_id have exited."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        running = [
            c for c in client.containers.list()
            if run_id in c.name and c.status == "running"
        ]
        if not running:
            return
        time.sleep(3)
    raise TimeoutError(f"Containers still running after {timeout}s")


def sample_docker_stats(client: docker.DockerClient, service_prefix: str,
                         duration: int = 15) -> tuple[float, float]:
    """
    Sample CPU% and memory (MB) of containers matching service_prefix
    over `duration` seconds. Returns (mean_cpu_pct, mean_mem_mb).
    """
    cpu_samples, mem_samples = [], []
    deadline = time.time() + duration
    while time.time() < deadline:
        for c in client.containers.list():
            if service_prefix not in c.name:
                continue
            try:
                stats = c.stats(stream=False)
                cpu_delta = stats["cpu_stats"]["cpu_usage"]["total_usage"] - \
                            stats["precpu_stats"]["cpu_usage"]["total_usage"]
                sys_delta  = stats["cpu_stats"]["system_cpu_usage"] - \
                             stats["precpu_stats"]["system_cpu_usage"]
                ncpus = stats["cpu_stats"].get("online_cpus", 1)
                cpu_pct = (cpu_delta / sys_delta) * ncpus * 100 if sys_delta > 0 else 0
                mem_mb = stats["memory_stats"]["usage"] / 1_048_576
                cpu_samples.append(cpu_pct)
                mem_samples.append(mem_mb)
            except Exception:
                pass
        time.sleep(2)
    if not cpu_samples:
        return 0.0, 0.0
    return statistics.mean(cpu_samples), statistics.mean(mem_samples)


def collect_latencies(arch: str, run_id: str) -> list[float]:
    result_dir = RESULTS / f"arch_{arch.lower()}" / run_id
    latencies = []
    if not result_dir.exists():
        return latencies
    for f in result_dir.glob("*.jsonl"):
        with open(f) as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                    if "e2e_ms" in rec:
                        latencies.append(rec["e2e_ms"])
                except json.JSONDecodeError:
                    pass
    return latencies


def percentile(data: list[float], pct: float) -> float:
    if not data:
        return 0.0
    data_sorted = sorted(data)
    k = (len(data_sorted) - 1) * pct / 100
    lo, hi = int(k), min(int(k) + 1, len(data_sorted) - 1)
    return data_sorted[lo] + (data_sorted[hi] - data_sorted[lo]) * (k - lo)


def block_rate(arch: str, run_id: str) -> float:
    latencies_dir = RESULTS / f"arch_{arch.lower()}" / run_id
    total, blocked = 0, 0
    if not latencies_dir.exists():
        return 0.0
    for f in latencies_dir.glob("*.jsonl"):
        with open(f) as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                    total += 1
                    if rec.get("blocked"):
                        blocked += 1
                except json.JSONDecodeError:
                    pass
    return round(blocked / total, 4) if total > 0 else 0.0


def run_arch_a(n: int, repeat: int, num_queries: int,
               docker_client: docker.DockerClient) -> dict:
    run_id = f"archA_N{n}_r{repeat}_{int(time.time())}"
    (RESULTS / "arch_a" / run_id).mkdir(parents=True, exist_ok=True)

    print(f"\n>>> Arch A | N={n} | repeat={repeat}/{args.repeats} | {run_id}")
    stack_down("a")

    # Start infrastructure (nginx + workers + mock_llm)
    run_cmd(
        ["docker", "compose"] + compose_file("a") +
        ["up", "-d", "--build",
         "nginx", "guardrail_worker_1", "guardrail_worker_2",
         "guardrail_worker_3", "mock_llm_a"]
    )
    print("  Waiting for workers to be healthy…")
    time.sleep(90)   # model warm-up time

    # Start stats sampling in background (tracks worker CPU during the run)
    import threading
    stats_result: dict = {}
    def _sample():
        cpu, mem = sample_docker_stats(docker_client, "guardrail_worker", duration=300)
        stats_result["cpu"] = cpu
        stats_result["mem"] = mem
    t_stats = threading.Thread(target=_sample, daemon=True)
    t_stats.start()

    # Launch N clients
    procs = []
    for i in range(1, n + 1):
        node_id = f"client-{i:04d}"
        env = {
            **os.environ,
            "NODE_ID": node_id,
            "RUN_ID": run_id,
            "NUM_QUERIES": str(num_queries),
        }
        p = subprocess.Popen(
            ["docker", "compose"] + compose_file("a") +
            ["run", "--rm", "-e", f"NODE_ID={node_id}",
             "-e", f"RUN_ID={run_id}",
             "-e", f"NUM_QUERIES={num_queries}",
             "mock_client"],
            cwd=BASE_DIR, env=env,
        )
        procs.append(p)
        time.sleep(0.3)   # stagger start

    for p in procs:
        p.wait()

    t_stats.join(timeout=5)

    latencies = collect_latencies("a", run_id)
    return {
        "arch": "A", "N": n, "repeat": repeat, "run_id": run_id,
        "p50_ms": round(percentile(latencies, 50), 2),
        "p95_ms": round(percentile(latencies, 95), 2),
        "p99_ms": round(percentile(latencies, 99), 2),
        "mean_ms": round(statistics.mean(latencies) if latencies else 0, 2),
        "block_rate": block_rate("a", run_id),
        "worker_cpu_pct_mean": round(stats_result.get("cpu", 0), 2),
        "worker_mem_mb_mean": round(stats_result.get("mem", 0), 2),
        "timestamp": datetime.utcnow().isoformat(),
    }


def run_arch_b(n: int, repeat: int, num_queries: int,
               docker_client: docker.DockerClient) -> dict:
    run_id = f"archB_N{n}_r{repeat}_{int(time.time())}"
    (RESULTS / "arch_b" / run_id).mkdir(parents=True, exist_ok=True)

    print(f"\n>>> Arch B | N={n} | repeat={repeat}/{args.repeats} | {run_id}")
    stack_down("b")

    # Start mock_llm (JWT required)
    run_cmd(
        ["docker", "compose"] + compose_file("b") +
        ["up", "-d", "--build", "mock_llm_b"]
    )
    time.sleep(5)

    # Launch N user_node containers (each runs local guardrail + client)
    procs = []
    for i in range(1, n + 1):
        node_id = f"node-{i:04d}"
        p = subprocess.Popen(
            ["docker", "compose"] + compose_file("b") +
            ["run", "--rm",
             "-e", f"NODE_ID={node_id}",
             "-e", f"RUN_ID={run_id}",
             "-e", f"NUM_QUERIES={num_queries}",
             "-e", f"JWT_SECRET={JWT_SECRET}",
             "user_node"],
            cwd=BASE_DIR,
        )
        procs.append(p)
        time.sleep(0.5)

    for p in procs:
        p.wait()

    latencies = collect_latencies("b", run_id)
    return {
        "arch": "B", "N": n, "repeat": repeat, "run_id": run_id,
        "p50_ms": round(percentile(latencies, 50), 2),
        "p95_ms": round(percentile(latencies, 95), 2),
        "p99_ms": round(percentile(latencies, 99), 2),
        "mean_ms": round(statistics.mean(latencies) if latencies else 0, 2),
        "block_rate": block_rate("b", run_id),
        "worker_cpu_pct_mean": 0.0,   # distributed — no central worker to measure
        "worker_mem_mb_mean": 0.0,
        "timestamp": datetime.utcnow().isoformat(),
    }


def print_summary(rows: list[dict]):
    print("\n" + "=" * 80)
    print(f"{'Arch':<6}{'N':>5}{'Rep':>5}{'P50':>9}{'P95':>9}{'P99':>9}{'Block%':>8}{'CPU%':>8}")
    print("-" * 80)
    for r in rows:
        print(f"{r['arch']:<6}{r['N']:>5}{r['repeat']:>5}"
              f"{r['p50_ms']:>9.1f}{r['p95_ms']:>9.1f}{r['p99_ms']:>9.1f}"
              f"{r['block_rate']*100:>7.1f}%{r['worker_cpu_pct_mean']:>7.1f}%")
    print("=" * 80)
    print(f"CSV → {CSV_OUT}")


def write_csv(rows: list[dict]):
    RESULTS.mkdir(parents=True, exist_ok=True)
    write_header = not CSV_OUT.exists()
    with open(CSV_OUT, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=CSV_HEADERS)
        if write_header:
            w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--n", nargs="+", type=int, default=[10, 50, 100])
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--queries", type=int, default=200)
    parser.add_argument("--arch", choices=["a", "b", "both"], default="both")
    args = parser.parse_args()

    docker_client = docker.from_env()
    rows: list[dict] = []

    for n in args.n:
        for rep in range(1, args.repeats + 1):
            if args.arch in ("a", "both"):
                row = run_arch_a(n, rep, args.queries, docker_client)
                rows.append(row)
                write_csv([row])
                stack_down("a")
                time.sleep(10)

            if args.arch in ("b", "both"):
                row = run_arch_b(n, rep, args.queries, docker_client)
                rows.append(row)
                write_csv([row])
                stack_down("b")
                time.sleep(10)

    print_summary(rows)
