#!/usr/bin/env python3
"""Compares the trained model with the stock one on the held-out part, by what the real agent decided, and
decides whether the model may be released (exit 1: it may not).

Release gate (all of them):
  - balanced accuracy (mean of attacks blocked and legitimate requests passed) not lower than the stock model's
    by more than --max-ba-drop (the default 0.1 pp: the retraining of the model against itself moves it by
    sampling noise);
  - legitimate requests passed (TNR) not lower by more than --max-tnr-drop, attacks blocked (TPR) not lower by
    more than --max-tpr-drop;
  - inspection: every held-out request in which the agent found keywords with the stock model was also inspected
    with the new one (>= 99.5%; the signatures are the same). Otherwise part of the run went past the agent
    (fail-open while it started) and the verdicts are not the model's;
  - parity: the score the agent gave each value with the new model is the score model/waapmodel.py computes for
    it from the same keywords (>= 99.9% of the values within 0.001). Otherwise the agent does not read the model
    as the trainer meant it, and the numbers above prove nothing about the next model.

  python3 model/evaluate.py --samples samples.jsonl --stock verdicts-stock.jsonl \
      --previous verdicts-previous.jsonl --candidate verdicts-new.jsonl \
      --dump dump-new --stock-dump dump-stock --model out/waap.data --summary report.md --out metrics.json
"""

import argparse
import glob
import json
import math
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sweep import operating_point
from waapmodel import Model, load_waap_data, read_dump  # noqa: E402


def usable(v):
    """an answer of the stack: the block page (403), the page of the site (2xx) or its 404 for a path that is not
    there. The last is the answer a fuzzer of paths meets, and the answer of the upstream of the training
    (deploy/test/upstream): it is a decision of the agent, not a lost request (0 or 400 of nginx)."""
    return v is not None and (v["status"] in (403, 404) or 200 <= v["status"] < 300)


def metrics(samples, verdicts, ids):
    total = {"tp": 0, "fn": 0, "tn": 0, "fp": 0, "no_answer": 0}
    by_category = {}
    for sid in ids:
        v = verdicts.get(sid)
        s = samples[sid]
        if not usable(v):
            total["no_answer"] += 1
            continue
        key = ("tp" if v["blocked"] else "fn") if s["label"] == 1 else ("fp" if v["blocked"] else "tn")
        total[key] += 1
        cat = by_category.setdefault(f'{s["source"]}/{s["category"]}' if s["source"] != "wcp-legit" else
                                     "wcp-legit", {"tp": 0, "fn": 0, "tn": 0, "fp": 0})
        cat[key] += 1
    return summarize(total), {k: summarize(v) for k, v in sorted(by_category.items())}


def summarize(c):
    attacks, legit = c["tp"] + c["fn"], c["tn"] + c["fp"]
    tpr = c["tp"] / attacks if attacks else None
    tnr = c["tn"] / legit if legit else None
    ba = (tpr + tnr) / 2 if tpr is not None and tnr is not None else None
    accuracy = (c["tp"] + c["tn"]) / (attacks + legit) if attacks + legit else None
    return {**c, "attacks": attacks, "legitimate": legit, "tpr": tpr, "tnr": tnr,
            "accuracy": accuracy, "balanced_accuracy": ba}


# NginxionS: the requests of one session are sent from one source over one connection (model/replay.py), so the
# agent sees the behavior of a client. The first requests of a session meet a client the agent knows nothing
# about (cold); the rest are judged with the window of the session (warm). A list of a fuzzer is blocked when
# almost every request of it is (the model weighs the behavior of the client, not one payload at a time).
COLD_REQUESTS = 20
LIST_BLOCKED_SHARE = 0.90
LIST_MIN_REQUESTS = 20


def session_metrics(samples, verdicts, ids):
    """the requests of each session in the order they were sent, and the lists of the fuzzers that are blocked"""
    sessions = {}
    for sid in ids:
        s = samples[sid]
        v = verdicts.get(sid)
        d = sessions.setdefault(s["session"], {"label": s["label"], "source": s["source"],
                                               "category": s["category"], "blocked": []})
        d["blocked"].append(bool(v["blocked"]) if usable(v) else None)

    cold = {"tp": 0, "fn": 0, "tn": 0, "fp": 0}
    warm = {"tp": 0, "fn": 0, "tn": 0, "fp": 0}
    fuzz = {"tp": 0, "fn": 0}
    lists = []
    for name, d in sessions.items():
        blocked = [b for b in d["blocked"] if b is not None]
        if not blocked:
            continue
        for i, b in enumerate(blocked):
            key = ("tp" if b else "fn") if d["label"] == 1 else ("fp" if b else "tn")
            (cold if i < COLD_REQUESTS else warm)[key] += 1
        is_fuzz_list = d["label"] == 1 and "/FuzzLists/" in name
        if is_fuzz_list:
            fuzz["tp"] += sum(blocked)
            fuzz["fn"] += len(blocked) - sum(blocked)
        if d["label"] == 1 and len(blocked) >= LIST_MIN_REQUESTS and (is_fuzz_list or name.startswith("malicious:")):
            lists.append({"session": name, "requests": len(blocked), "blocked": sum(blocked),
                          "tpr": sum(blocked) / len(blocked), "fuzz": is_fuzz_list})
    lists.sort(key=lambda item: -item["requests"])
    fuzz_lists = [item for item in lists if item["fuzz"]]
    malicious = [item for item in lists if not item["fuzz"]]
    return {"cold": summarize(cold), "warm": summarize(warm),
            "fuzz": summarize({**fuzz, "tn": 0, "fp": 0}),
            "fuzz_lists": len(fuzz_lists),
            "fuzz_lists_blocked": sum(1 for item in fuzz_lists if item["tpr"] >= LIST_BLOCKED_SHARE),
            "malicious_lists": len(malicious),
            "malicious_lists_blocked": sum(1 for item in malicious if item["tpr"] >= LIST_BLOCKED_SHARE),
            "largest_lists": lists[:10]}


def parity(model, rows):
    checked = matched = 0
    worst = []
    for sid, rs in rows.items():
        for r in rs:
            expected = model.score(r["keywords"], r["combinations"])
            checked += 1
            diff = abs(expected - r["score"])
            if diff <= 1e-3:
                matched += 1
            elif len(worst) < 5:
                worst.append({"sample": sid, "agent": r["score"], "model": round(expected, 6),
                              "keywords": r["keywords"][:10]})
    return {"values": checked, "matched": matched, "share": matched / checked if checked else None,
            "examples": worst}


def pct(x):
    return "—" if x is None else f"{x * 100:.2f}%"


def count(x):
    return "—" if x is None else f"{x:,}".replace(",", " ")


def verdict_symbol(v):
    if v is None or v.get("status") == 0:
        return "—"
    return "✅" if v["blocked"] else "❌"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--samples", required=True)
    ap.add_argument("--stock", required=True, help="verdicts of the stock model")
    ap.add_argument("--previous", help="verdicts of the previous generation model (optional)")
    ap.add_argument("--candidate", required=True, help="verdicts of the new model")
    ap.add_argument("--dump", required=True, help="feature dump of the new model's run")
    ap.add_argument("--stock-dump", required=True, help="feature dump of the stock model's run")
    ap.add_argument("--model", required=True, help="waap.data of the new model")
    ap.add_argument("--card", help="model-card.json of the trainer, shown in the report")
    ap.add_argument("--max-tnr-drop", type=float, default=0.02)
    ap.add_argument("--max-tpr-drop", type=float, default=0.005)
    ap.add_argument("--max-ba-drop", type=float, default=0.001,
                    help="allowed drop of balanced accuracy (0.001 = 0.1 pp: the retraining against itself moves it by noise)")
    ap.add_argument("--target-tnr", type=float, default=0.97,
                    help="the model must pass at least this share of the legitimate requests")
    ap.add_argument("--target-tpr", type=float, default=0.70,
                    help="the model should block at least this share of the attacks (the goal; see docs/MODEL.md)")
    ap.add_argument("--max-fpr", type=float, default=0.03,
                    help="the share of legitimate requests the model may block to gain detection")
    ap.add_argument("--summary", help="Markdown report (append)")
    ap.add_argument("--requests", help="JSONL of every held-out request: its label, its session, the verdicts of both models")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    for name in ("max_tnr_drop", "max_tpr_drop", "target_tnr", "target_tpr", "max_fpr"):
        value = getattr(args, name)
        if not 0.0 <= value <= 1.0:
            ap.error(f"--{name.replace('_', '-')} must be in [0, 1]")

    samples = {}
    with open(args.samples, encoding="utf-8") as f:
        for line in f:
            s = json.loads(line)
            samples[s["id"]] = {"label": s["label"], "split": s["split"], "source": s["source"],
                                "category": s["category"], "url": s.get("url", ""),
                                "method": s.get("method", ""), "session": s.get("session") or s["group"]}
    test = [sid for sid, s in samples.items() if s["split"] == "test"]

    def load_verdicts(path):
        out = {}
        with open(path, encoding="utf-8") as f:
            for line in f:
                v = json.loads(line)
                out[v["id"]] = v
        return out

    stock_v = load_verdicts(args.stock)
    new_v = load_verdicts(args.candidate)
    previous_v = load_verdicts(args.previous) if args.previous else None

    paired = [sid for sid in test if usable(stock_v.get(sid)) and usable(new_v.get(sid))]
    unpaired = len(test) - len(paired)
    stock, stock_cat = metrics(samples, stock_v, paired)
    new, new_cat = metrics(samples, new_v, paired)
    stock_sessions = session_metrics(samples, stock_v, test)
    new_sessions = session_metrics(samples, new_v, test)
    for summary, verdicts in ((stock, stock_v), (new, new_v)):
        summary["no_answer"] = sum(not usable(verdicts.get(sid)) for sid in test)
    previous = None
    previous_cat = {}
    if previous_v is not None:
        previous, previous_cat = metrics(samples, previous_v, paired)

    model = Model.from_scores(load_waap_data(args.model)["waap_scores"])
    new_rows = read_dump(sorted(glob.glob(str(Path(args.dump) / "*.jsonl"))))
    par = parity(model, new_rows)
    stock_seen = {sid for sid in read_dump(sorted(glob.glob(str(Path(args.stock_dump) / "*.jsonl"))))
                  if sid in samples and samples[sid]["split"] == "test"}
    inspected = len(stock_seen & set(new_rows)) / len(stock_seen) if stock_seen else None

    checks = []

    def check(name, ok, detail, blocking=True):
        checks.append({"check": name, "ok": bool(ok), "detail": detail, "blocking": blocking})

    check("inspection", inspected is not None and inspected >= 0.995,
          f'{pct(inspected)} of the held-out requests with keywords reached the agent with the new model')
    check("parity", par["share"] is not None and par["share"] >= 0.999,
          f'{par["matched"]}/{par["values"]} values scored by the agent as the trainer computes')
    check("answers", unpaired <= max(10, len(test) // 100),
          f"{len(paired)}/{len(test)} requests with usable answers from both agents (>= 99% required)")
    check("balanced accuracy", (new["balanced_accuracy"] or 0) >= (stock["balanced_accuracy"] or 0) - args.max_ba_drop,
          f'{pct(new["balanced_accuracy"])} vs {pct(stock["balanced_accuracy"])} '
          f'(drop allowed {args.max_ba_drop * 100:.2f} pp)')
    check("legitimate passed (TNR)", (new["tnr"] or 0) >= (stock["tnr"] or 0) - args.max_tnr_drop,
          f'{pct(new["tnr"])} vs {pct(stock["tnr"])} (drop allowed {args.max_tnr_drop * 100:.2f} pp)')
    check("attacks blocked (TPR)", (new["tpr"] or 0) >= (stock["tpr"] or 0) - args.max_tpr_drop,
          f'{pct(new["tpr"])} vs {pct(stock["tpr"])} (drop allowed {args.max_tpr_drop * 100:.2f} pp)')
    check("target tnr", new["tnr"] is not None and new["tnr"] >= args.target_tnr,
          f'{pct(new["tnr"])}, target >= {pct(args.target_tnr)}')
    # the fuzzing lists: the goal of the third generation of the model (the goal is not blocking: the model is
    # still learned on them, and the gates above decide whether it is released)
    for key, label in (("payloads:IntruderPayloads/Fuzzing", "fuzzing lists"),
                       ("payloads:PayloadsAllTheThings/Directory Traversal", "directory traversal"),
                       ("payloads:mgm-web-attack-payloads/XSS Injection", "xss"),
                       ("payloads:PayloadsAllTheThings/SQL Injection", "sql injection")):
        cat = (new_cat.get(key) or {}).get("tpr")
        stock_cat_tpr = (stock_cat.get(key) or {}).get("tpr")
        if cat is None:
            continue
        check(f"attacks blocked: {label}", True,
              f'{pct(cat)}' + (f' (the model of the image: {pct(stock_cat_tpr)})' if stock_cat_tpr is not None else ''),
              blocking=False)
    # NginxionS: the lists as sessions. The requests of a list come from one source over one connection
    # (model/replay.py), so the agent sees a fuzzer: many paths, many values, many 404. A list is blocked when
    # the model blocks the client, not one payload at a time; the goal is 90% of the requests of the lists,
    # and a list of its own counts as blocked from the same 90% (docs/MODEL.md).
    lists = new_sessions["fuzz_lists"]
    stock_lists = stock_sessions["fuzz_lists"]
    fuzz_tpr = (new_sessions["fuzz"] or {}).get("tpr")
    check("fuzzing lists: the requests of a list are blocked (goal)",
          fuzz_tpr is not None and fuzz_tpr >= LIST_BLOCKED_SHARE,
          f'{pct(fuzz_tpr)} of the requests of the lists (the model of the image: '
          f'{pct(stock_sessions["fuzz"]["tpr"])}); '
          f'{new_sessions["fuzz_lists_blocked"]}/{lists} lists from {pct(LIST_BLOCKED_SHARE)} blocked '
          f'(the model of the image: {stock_sessions["fuzz_lists_blocked"]}/{stock_lists})',
          blocking=False)
    if new_sessions["malicious_lists"]:
        check("the lists of the malicious set as sessions (goal)", True,
              f'{new_sessions["malicious_lists_blocked"]}/{new_sessions["malicious_lists"]} categories with at '
              f'least {pct(LIST_BLOCKED_SHARE)} of their requests blocked (the model of the image: '
              f'{stock_sessions["malicious_lists_blocked"]}/{stock_sessions["malicious_lists"]})',
              blocking=False)
    check("session: the first requests and the rest (goal)", True,
          f'the first {COLD_REQUESTS} requests of a session: {pct(new_sessions["cold"]["tpr"])} of the attacks '
          f'blocked, {pct(new_sessions["cold"]["tnr"])} of the legitimate passed; after them: '
          f'{pct(new_sessions["warm"]["tpr"])} and {pct(new_sessions["warm"]["tnr"])}',
          blocking=False)
    fpr = new["fp"] / (new["fp"] + new["tn"]) if new["fp"] is not None and new["fp"] + new["tn"] else None
    stock_fpr = stock["fp"] / (stock["fp"] + stock["tn"]) if stock["fp"] + stock["tn"] else None
    check("false block rate", fpr is not None and fpr <= args.max_fpr,
          f'{pct(fpr)} of the legitimate requests blocked, budget <= {pct(args.max_fpr)} (stock {pct(stock_fpr)})')
    # the same tolerance as TPR above: one attack more or less is noise with this many requests
    missed_allowed = stock["fn"] + int(new["attacks"] * args.max_tpr_drop)
    check("missed attacks", new["fn"] <= missed_allowed,
          f'{new["fn"]} missed attacks, stock {stock["fn"]} (allowed {missed_allowed})')
    # NginxionS: 70% of attacks blocked is the goal, not a gate -- the keyword model cannot reach it while
    # path and header payloads give the agent no keyword to score (docs/MODEL.md); the gate above still
    # requires a real gain (fewer missed attacks, TPR not lower than the image model) within the FPR budget.
    check("target tpr (goal)", new["tpr"] is not None and new["tpr"] >= args.target_tpr,
          f'{pct(new["tpr"])}, goal >= {pct(args.target_tpr)}', blocking=False)
    passed = all(c["ok"] for c in checks if c["blocking"])
    held_scores = [(samples[sid]["label"], max((r["score"] for r in new_rows.get(sid, [])),
                                                default=-math.inf)) for sid in paired]
    sweep = []
    if new["attacks"] and new["legitimate"] and any(math.isfinite(v) for _, v in held_scores):
        # the whole TPR/TNR curve: where a stricter cut stops catching attacks and a looser one starts
        # blocking legitimate traffic. The goal is a cut that keeps TNR high and lifts TPR out of the 50s.
        for target in (0.995, 0.99, 0.985, 0.98, 0.975, 0.97, 0.96, 0.95, 0.93, 0.90):
            try:
                sweep.append({"min_tnr": target, **operating_point(held_scores, target)})
            except ValueError:
                continue
    card = json.loads(Path(args.card).read_text(encoding="utf-8")) if args.card else None

    result = {"passed": passed, "checks": checks, "stock": stock, "previous": previous, "candidate": new,
              "parity": par, "inspected": inspected, "paired": len(paired), "unpaired": unpaired, "score_sweep": sweep,
              "sessions": {"stock": stock_sessions, "candidate": new_sessions},
              "by_category": {k: {"stock": stock_cat.get(k), "previous": previous_cat.get(k),
                                  "candidate": v} for k, v in new_cat.items()},
              "card": card}
    Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # NginxionS: every request of the held-out part with its label and the decisions of both models. The report
    # shows totals; this file shows which legitimate request was blocked and which attack was missed. It holds the
    # list of a fuzzer in the order of the session, so a row also shows where in the session it was passed.
    if args.requests:
        with open(args.requests, "w", encoding="utf-8") as f:
            for sid in test:
                s = samples[sid]
                row = {"sample": sid, "label": s["label"], "session": s["session"], "source": s["source"],
                       "category": s["category"], "method": s["method"], "url": s["url"][:500]}
                for name, verdicts in (("stock", stock_v), ("new", new_v)):
                    v = verdicts.get(sid)
                    row[name] = ({"status": v["status"], "blocked": bool(v["blocked"])}
                                 if usable(v) else None)
                f.write(json.dumps(row, ensure_ascii=False) + "\n")

    lines = [f'## Модель WAF: {"✅ можно выпускать" if passed else "❌ не выпускается"}', ""]
    if card:
        lines += [f'`{card["model_version"]}`, sha256 `{card["sha256"][:16]}…`; порог — макс. оценка '
                  f'{card["threshold"]["max_score"]:.3f} (объясняет {pct(card["threshold"]["explains_stock_verdicts"])} '
                  f'решений модели образа)', ""]

    # ---------- краткая таблица ----------
    cols = []
    cols.append(("Модель образа", stock))
    if previous:
        cols.append(("Предыдущее поколение", previous))
    cols.append(("Новая модель", new))

    header = "| | " + " | ".join(name for name, _ in cols) + " |"
    sep = "|---|" + "|".join("---" for _ in cols) + "|"
    lines += [header, sep]

    rows_def = [
        ("атаки заблокированы (TPR)", "tpr", True, ("tp", "attacks")),
        ("легитимные пропущены (TNR)", "tnr", True, ("tn", "legitimate")),
        ("точность (accuracy)", "accuracy", True, None),
        ("сбалансированная точность", "balanced_accuracy", True, None),
        ("ложные блокировки", "fp", False, None),
        ("пропущенные атаки", "fn", False, None),
    ]
    for name, key, is_pct, pair in rows_def:
        cells = []
        for _, m in cols:
            v = m[key]
            if v is None:
                cells.append("—")
            elif is_pct:
                # NginxionS: the share alone hides how many requests it is: 99.74% of 44 363, not of 4 000
                detail = f" ({count(m[pair[0]])} из {count(m[pair[1]])})" if pair else ""
                cells.append(pct(v) + detail)
            else:
                cells.append(count(v))
        lines.append(f"| {name} | " + " | ".join(cells) + " |")

    # ---------- по классам атак ----------
    cats = sorted(new_cat.items(), key=lambda kv: -((kv[1] or {}).get("attacks") or 0))
    hot = [(k, v) for k, v in cats if (v.get("attacks") or 0) >= 100]
    if hot:
        lines += ["", "По классам атак (новая модель; в скобках — стоковая модель образа)", "",
                  "| Класс | Атак | Заблокировано | TPR | TPR стоковой |",
                  "|---|---|---|---|---|"]
        for k, v in hot:
            tpr = v.get("tpr")
            stpr = (stock_cat.get(k) or {}).get("tpr")
            lines.append(
                f"| {k} | {v.get('attacks', 0)} | {v.get('tp', 0)} | "
                f"{pct(tpr) if tpr is not None else '—'} | {pct(stpr) if stpr is not None else '—'} |")

    lines += ["", f"Сопоставлены ответы на {len(paired)} из {len(test)} запросов.", ""]
    for c in checks:
        mark = "ℹ️" if not c.get("blocking", True) else ("✅" if c["ok"] else "❌")
        note = " (цель, выпуск не блокирует)" if not c.get("blocking", True) else ""
        lines.append(f"- {mark} {c['check']} — {c['detail']}{note}")

    # NginxionS: the lists of the fuzzers as sessions (the requests of one list come from one source over one
    # connection): the model of the image sees one payload at a time, the new one sees the client
    if new_sessions["largest_lists"]:
        lines += ["", "Списки перебора как сессии (самые большие; заявки одного списка идут из одного источника "
                      "по одному соединению)", "",
                  "| Список | Запросов | Заблокировано | TPR |", "|---|---|---|---|"]
        for item in new_sessions["largest_lists"]:
            lines.append(f"| {item['session']} | {item['requests']} | {item['blocked']} | {pct(item['tpr'])} |")
    if sweep:
        lines += ["", "Диагностика по оценкам на отложенной выборке", "",
                  "| Цель TNR | Расчётный TNR | Расчётный TPR | FP | FN |", "|---|---|---|---|---|"]
        for point in sweep:
            lines.append(f"| {pct(point['min_tnr'])} | {pct(point['tnr'])} | {pct(point['tpr'])} | "
                         f"{point['fp']} | {point['fn']} |")

    if card:
        tr = card.get("training", {})
        lines += ["", "Готовность к новому поколению:",
                  f"- легальных запросов в обучении: {count(tr.get('legitimate'))}",
                  f"- нелегальных запросов в обучении: {count(tr.get('attacks'))}",
                  f"- признаков в модели: {count(tr.get('features'))}",
                  f"- обучающих атак без записанных признаков: {count(tr.get('attacks_without_keywords'))}",
                  ""]

    # NginxionS: who stands behind the totals — the sessions with the most legitimate requests the model blocked
    # and with the most attacks it passed. The report shows totals, and a share of 99.78% does not say which site
    # paid for it; the whole list, request by request, is in requests.jsonl of the artifact.
    def grouped(label, want_blocked):
        by = {}
        for sid in test:
            v = new_v.get(sid)
            if samples[sid]["label"] != label or not usable(v) or bool(v["blocked"]) != want_blocked:
                continue
            d = by.setdefault(samples[sid]["session"], {"n": 0, "url": samples[sid]["url"]})
            d["n"] += 1
        return sorted(by.items(), key=lambda kv: -kv[1]["n"])

    false_blocks = grouped(0, True)
    missed = grouped(1, False)
    if false_blocks or missed:
        lines += ["", "Кого это касается (новая модель; каждый запрос — в `requests.jsonl`)", ""]
    if false_blocks:
        lines += ["| Легитимный сеанс | Заблокировано | Пример запроса |", "|---|---|---|"]
        for name, d in false_blocks[:5]:
            url = d["url"].replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(f"| {name} | {count(d['n'])} | {url} |")
        lines.append("")
    if missed:
        lines += ["| Сеанс атак | Пропущено | Пример запроса |", "|---|---|---|"]
        for name, d in missed[:5]:
            url = d["url"].replace("|", "\\|").replace("\n", " ")[:120]
            lines.append(f"| {name} | {count(d['n'])} | {url} |")
        lines.append("")

    lines += ["", "Отложенная часть (сайты и полезные нагрузки, которых модель не видела), решения настоящего агента:", ""]

    lines += ["", "📊 **Каждый запрос отложенной части** — артефакт `waf-model`, файл `requests.jsonl`: запрос, метка "
              "(атака или легитимный), сессия и решение обеих моделей (код и блокировка); строки идут в порядке "
              "сессии, поэтому видно, какие запросы списка прошли до того, как окно клиента наполнилось.", ""]

    # NginxionS: GitHub summary has 1MB size limit; detailed report with 610k rows is 18MB
    # Link to full logs instead
    run_id = os.environ.get('GITHUB_RUN_ID', '#')
    lines += [f"📊 **Детальный отчёт по каждому запросу**: см. [лог CI](https://github.com/opensophy-projects/NginxionS/actions/runs/{run_id})",
              ""]

    if par["examples"]:
        lines += ["Расхождения оценки агента и тренера (первые):", "", "```json",
                  json.dumps(par["examples"], ensure_ascii=False, indent=1), "```", ""]
    text = "\n".join(lines)
    print(text)
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as f:
            f.write(text + "\n")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
