#!/usr/bin/env python3
"""The load of the stack as the release report of the model (docs/MODEL.md): what one request costs and how much
the stack does in a second on the hardware of the run.

`model/replay.py --timings` writes the time of every request of the held-out part; the run of the training samples
`docker stats` while it goes and writes a line per container per second. This script turns the two into `perf.json`
and a table for `report.md` (it is also the Summary of the Training run):

  python3 model/perf.py --timings timings-perf.jsonl --stats docker-stats.tsv \
      --workers 8 --hardware "GitHub Actions ubuntu-latest (4 vCPU, 16 GB)" \
      --out perf.json --markdown perf.md

The numbers are the whole path nginx -> attachment -> open-appsec -> model, because that is what the requests of the
run met: the latency is the answer of the stack, not the score of the model. The time is measured by the client, so
it holds the waiting in the queue of the eight connections too; the throughput is the requests of the run over its
wall time, and the peak is the busiest second of it (the start of a session is where the state is empty).
"""

import argparse
import json
import sys
from collections import Counter, defaultdict


def percentile(sorted_values, share):
    """the value below which `share` of the requests are (nearest rank, no interpolation)"""
    if not sorted_values:
        return 0.0
    index = min(len(sorted_values) - 1, max(0, int(round(share * (len(sorted_values) - 1)))))
    return sorted_values[index]


def read_timings(path):
    rows = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue  # a line cut by a stopped run
            if isinstance(row.get("ms"), (int, float)):
                rows.append(row)
    return rows


def memory_mib(text):
    """the first half of the MemUsage of docker stats ("120.3MiB / 2GiB") in MiB"""
    part = text.split("/")[0].strip()
    units = {"B": 1 / (1024 * 1024), "KiB": 1 / 1024, "MiB": 1, "GiB": 1024, "TiB": 1024 * 1024}
    for unit in sorted(units, key=len, reverse=True):
        if part.endswith(unit):
            try:
                return float(part[: -len(unit)]) * units[unit]
            except ValueError:
                return None
    try:
        return float(part) / (1024 * 1024)
    except ValueError:
        return None


def read_stats(path):
    """the samples of docker stats: {"container": {"cpu": [...], "mem": [...]}}"""
    stats = defaultdict(lambda: {"cpu": [], "mem": []})
    try:
        f = open(path, encoding="utf-8")
    except OSError:
        return {}
    with f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) != 3:
                continue
            name, cpu, mem = parts
            try:
                stats[name]["cpu"].append(float(cpu.rstrip("%")))
            except ValueError:
                pass
            value = memory_mib(mem)
            if value is not None:
                stats[name]["mem"].append(value)
    return dict(stats)


def summarize(timings, stats, workers, hardware):
    seconds = max((row.get("t") or 0.0 for row in timings), default=0.0)
    latencies = sorted(row["ms"] for row in timings if row.get("status"))
    answered = sum(1 for row in timings if row.get("status"))
    # the busiest second of the run: the peak of the served requests, not the mean
    per_second = Counter(int(row.get("t") or 0.0) for row in timings if row.get("status"))
    model = {
        "hardware": hardware,
        "workers": workers,
        "requests": len(timings),
        "answered": answered,
        "no_answer": len(timings) - answered,
        "seconds": round(seconds, 1),
        "rps": round(answered / seconds, 1) if seconds > 0 else 0.0,
        "peak_rps_1s": max(per_second.values(), default=0),
        "latency_ms": {
            "min": round(latencies[0], 1) if latencies else 0.0,
            "mean": round(sum(latencies) / len(latencies), 1) if latencies else 0.0,
            "p50": round(percentile(latencies, 0.50), 1),
            "p90": round(percentile(latencies, 0.90), 1),
            "p95": round(percentile(latencies, 0.95), 1),
            "p99": round(percentile(latencies, 0.99), 1),
            "max": round(latencies[-1], 1) if latencies else 0.0,
        },
        "containers": {},
    }
    for name, values in sorted(stats.items()):
        cpu = values["cpu"]
        mem = values["mem"]
        model["containers"][name] = {
            "cpu_percent_peak": round(max(cpu), 1) if cpu else 0.0,
            "cpu_percent_mean": round(sum(cpu) / len(cpu), 1) if cpu else 0.0,
            "mem_mib_peak": round(max(mem), 1) if mem else 0.0,
            "mem_mib_mean": round(sum(mem) / len(mem), 1) if mem else 0.0,
        }
    return model


def markdown(model):
    l = model["latency_ms"]
    lines = [
        "",
        "## Нагрузка стека с новой моделью",
        "",
        f"Раннер: {model['hardware']}; соединений: {model['workers']}; запросов отложенной части: "
        f"{model['requests']} (ответов {model['answered']}, без ответа {model['no_answer']}).",
        "",
        "| | |",
        "|---|---|",
        f"| пропускная способность | **{model['rps']:.0f} req/s** (пик за 1 с: {model['peak_rps_1s']}) |",
        f"| задержка p50 / p95 / p99 | **{l['p50']:.1f} / {l['p95']:.1f} / {l['p99']:.1f} мс** "
        f"(средняя {l['mean']:.1f}, максимум {l['max']:.1f}) |",
    ]
    for name, c in model["containers"].items():
        lines.append(
            f"| {name}: CPU / память | {c['cpu_percent_peak']:.0f}% пик "
            f"(средняя {c['cpu_percent_mean']:.0f}%), {c['mem_mib_peak']:.0f} MiB пик |"
        )
    lines += [
        "",
        "Время измерено клиентом: это ответ всего пути nginx → attachment → open-appsec → модель, включая ожидание "
        "в очереди соединений. Пик за 1 с — самый занятой секундный интервал прогона; состояние источников в нём "
        "холодное (у прогона своя соль), как у новых клиентов.",
    ]
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--timings", required=True, help="the JSONL of model/replay.py --timings")
    ap.add_argument("--stats", help="the TSV of docker stats while the run went")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--hardware", default="")
    ap.add_argument("--out", help="the JSON of the report")
    ap.add_argument("--markdown", help="the table for report.md")
    args = ap.parse_args(argv)

    timings = read_timings(args.timings)
    if not timings:
        print(f"no timings in {args.timings}: the load did not run", file=sys.stderr)
        return 1
    model = summarize(timings, read_stats(args.stats) if args.stats else {}, args.workers, args.hardware)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(model, f, ensure_ascii=False, indent=1)
            f.write("\n")
    table = markdown(model)
    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(table)
            f.write("\n")
    print(table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
