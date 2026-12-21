#!/usr/bin/env python3
"""Benchmark of the two NginxionS model generations (gen-2 vs gen-3).

The report answers three questions:
  1. What is in each model (sha256, parameters, threshold, calibration, training statistics, feature weights);
  2. How much better is gen-3 on the held-out set of the Training CI run (the stock model of the gen-3 run is
     gen-2, so the gate report is a direct head-to-head comparison on the same requests);
  3. What data and resources were used to train the models (sources, payload collections, classes, cases, runs).

The training reports and metrics are the artifacts "waf-model" of the Training runs named in the model cards;
the script downloads them with the GitHub token of the workflow (actions: read). If an artifact is unavailable
(expired or no token), the report falls back to the model cards and the files in the repository.

  python3 scripts/model-benchmark.py --out reports/model-benchmark
"""

import argparse
import datetime
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "model"))
from waapmodel import AGENT_WEIGHTS, PATTERN_FEATURES  # noqa: E402

GENERATIONS = {
    "gen-2": ROOT / "training/generations/gen-2",
    "gen-3": ROOT / "training/generations/gen-3",
}
NUMERIC = re.compile(r"^(len|words|specials|entropy|run|digits)_\d+_$")
BEHAVIOR = re.compile(r"^bhw_")


def sh(value, digits=4):
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def pp(value):
    if value is None:
        return "—"
    return f"{value * 100:+.2f} п.п."


def pct(value):
    if value is None:
        return "—"
    return f"{value * 100:.2f}%"


def cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def table(headers, rows):
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        out.append("| " + " | ".join(cell(x) for x in row) + " |")
    return "\n".join(out)


def parse_run(card, override=None):
    if override:
        return str(override)
    match = re.search(r"прогон\s+(\d+)", card.get("source", ""))
    return match.group(1) if match else None


def api_json(url, token):
    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "nginxions-model-benchmark",
    })
    with urllib.request.urlopen(req, timeout=60) as response:
        return json.loads(response.read().decode("utf-8"))


def fetch_artifact(repo, run_id, token, dest):
    """download the waf-model artifact of a run and unpack the small files used by the report"""
    if not token:
        return {"ok": False, "error": "no GitHub token (GH_TOKEN/GITHUB_TOKEN)"}
    if not run_id:
        return {"ok": False, "error": "run id is not named in the model card"}
    try:
        meta = api_json(f"https://api.github.com/repos/{repo}/actions/runs/{run_id}/artifacts", token)
        artifact = next((a for a in meta.get("artifacts", []) if a.get("name") == "waf-model"), None)
        if artifact is None:
            return {"ok": False, "error": f"artifact waf-model is not found in run {run_id}"}
        if artifact.get("expired"):
            return {"ok": False, "error": f"artifact waf-model of run {run_id} is expired"}
        url = f"https://api.github.com/repos/{repo}/actions/artifacts/{artifact['id']}/zip"
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
            zip_path = tmp.name
        try:
            # curl follows the redirect of GitHub to the signed storage URL without forwarding the API token
            result = subprocess.run(
                ["curl", "-4", "-fsSL", "--retry", "3", "--connect-timeout", "15", "--max-time", "180",
                 "-H", f"Authorization: Bearer {token}", "-H", "Accept: application/vnd.github+json",
                 url, "-o", zip_path],
                capture_output=True, text=True,
            )
            if result.returncode != 0:
                raise OSError(result.stderr.strip() or "curl failed")
            data = Path(zip_path).read_bytes()
        finally:
            try:
                os.unlink(zip_path)
            except OSError:
                pass
        dest.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for name in archive.namelist():
                base = name.rsplit("/", 1)[-1]
                if base in ("metrics.json", "report.md", "model-card.json") or name.startswith("out/"):
                    archive.extract(name, dest)
        found = {}
        for name in ("metrics.json", "report.md", "model-card.json"):
            hits = sorted(dest.rglob(name))
            if hits:
                found[name] = hits[0]
        if "metrics.json" not in found:
            return {"ok": False, "error": "metrics.json is missing in the artifact"}
        metrics = json.loads(found["metrics.json"].read_text(encoding="utf-8"))
        report = found["report.md"].read_text(encoding="utf-8") if "report.md" in found else ""
        trainer_card = None
        if "model-card.json" in found:
            trainer_card = json.loads(found["model-card.json"].read_text(encoding="utf-8"))
        return {
            "ok": True,
            "artifact_id": artifact["id"],
            "run_id": str(run_id),
            "metrics": metrics,
            "report": report,
            "trainer_card": trainer_card,
            "dir": str(dest),
        }
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError, zipfile.BadZipFile) as exc:
        return {"ok": False, "error": str(exc)}


def load_model(gen, folder):
    waap = folder / "waap.data"
    card = json.loads((folder / "model-card.json").read_text(encoding="utf-8"))
    doc = json.loads(waap.read_text(encoding="utf-8"))
    pools = {p["key"]: p["value"] for p in doc["waap_scores"]["scorePools"]}
    base = pools["base_scores"]
    entries = {item["key"]: item["value"] for item in base["keyword_data"]}
    stats = base["keyword_stats"]
    sig = doc.get("waap_signatures", {})
    sig_counts = {k: len(v) for k, v in sig.items() if isinstance(v, (list, dict))}
    return {
        "gen": gen,
        "folder": str(folder.relative_to(ROOT)),
        "card": card,
        "file_bytes": waap.stat().st_size,
        "sha256": hashlib.sha256(waap.read_bytes()).hexdigest(),
        "doc_keys": list(doc.keys()),
        "model_version": doc.get("model_version"),
        "entries": entries,
        "stats": stats,
        "intercept": stats.get("intercept"),
        "log_nnz": stats.get("log_nnz_coef"),
        "features": len(entries),
        "pools": {name: len(pool.get("keyword_data", [])) for name, pool in pools.items()},
        "signatures": sig_counts,
    }


def diff_models(gen2, gen3):
    a, b = gen2["entries"], gen3["entries"]
    keys_a, keys_b = set(a), set(b)
    shared = sorted(keys_a & keys_b)
    added = sorted(keys_b - keys_a)
    removed = sorted(keys_a - keys_b)
    changed = []
    for key in shared:
        ca, cb = a[key].get("coef"), b[key].get("coef")
        if ca is None or cb is None:
            continue
        delta = cb - ca
        if delta != 0:
            changed.append((abs(delta), key, ca, cb, delta))
    changed.sort(reverse=True)
    numeric_keys = sorted(k for k in keys_a | keys_b if NUMERIC.match(k))
    behavior_keys = sorted(k for k in keys_a | keys_b if BEHAVIOR.match(k))

    def coef(model, key):
        entry = model["entries"].get(key)
        return entry.get("coef") if entry else None

    numeric = []
    for key in numeric_keys:
        ca, cb = coef(gen2, key), coef(gen3, key)
        numeric.append({
            "feature": key, "gen2": ca, "gen3": cb,
            "delta": (cb - ca) if ca is not None and cb is not None else None,
        })
    behavior = []
    for key in behavior_keys:
        ca, cb = coef(gen2, key), coef(gen3, key)
        behavior.append({
            "feature": key, "gen2": ca, "gen3": cb,
            "delta": (cb - ca) if ca is not None and cb is not None else None,
        })
    top_each = {}
    for gen, model in (("gen-2", gen2), ("gen-3", gen3)):
        ranked = sorted(
            ((v.get("coef"), k) for k, v in model["entries"].items() if isinstance(v.get("coef"), (int, float))),
            reverse=True,
        )
        top_each[gen] = {
            "top_positive": [{"feature": k, "coef": c} for c, k in ranked[:15]],
            "top_negative": [{"feature": k, "coef": c} for c, k in sorted(
                ((v.get("coef"), k) for k, v in model["entries"].items()
                 if isinstance(v.get("coef"), (int, float))),
            )[:15]],
        }
    return {
        "features_gen2": len(a),
        "features_gen3": len(b),
        "features_delta": len(b) - len(a),
        "shared": len(shared),
        "added": added,
        "removed": removed,
        "largest_changes": [
            {"feature": k, "gen2": ca, "gen3": cb, "delta": d}
            for _, k, ca, cb, d in changed[:40]
        ],
        "numeric": numeric,
        "behavior": behavior,
        "fixed_agent_weights": {
            "weights": dict(sorted(AGENT_WEIGHTS.items())),
            "pattern_features": list(PATTERN_FEATURES),
        },
        "top_each": top_each,
    }


def cases_resources():
    out = []
    cases_dir = ROOT / "model/cases"
    if not cases_dir.is_dir():
        return out
    for path in sorted(cases_dir.glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - the report lists a broken case file
            out.append({"file": path.name, "error": str(exc)})
            continue
        requests = doc.get("requests", [])
        out.append({
            "file": path.name,
            "label": doc.get("label"),
            "category": doc.get("category", path.stem),
            "requests": len(requests),
            "methods": sorted({str(r.get("method", "")) for r in requests}),
            "payload_samples": [
                str(r.get("url") or r.get("data") or "")[:60] for r in requests[:3]
            ],
        })
    return out


def gate_data(artifact):
    if not artifact.get("ok"):
        return None
    metrics = artifact["metrics"]
    return {
        "run_id": artifact["run_id"],
        "artifact_id": artifact["artifact_id"],
        "url": f"https://github.com/opensophy-projects/NginxionS/actions/runs/{artifact['run_id']}",
        "passed": metrics.get("passed"),
        "stock": metrics.get("stock"),
        "candidate": metrics.get("candidate"),
        "parity": metrics.get("parity"),
        "paired": metrics.get("paired"),
        "unpaired": metrics.get("unpaired"),
        "inspected": metrics.get("inspected"),
        "checks": metrics.get("checks", []),
        "sessions": metrics.get("sessions", {}),
        "by_category": metrics.get("by_category", {}),
        "score_sweep": metrics.get("score_sweep", []),
        "card": metrics.get("card"),
        "report": artifact.get("report", ""),
        "trainer_card": artifact.get("trainer_card"),
    }


def metrics_table(stock, candidate):
    rows = []
    for key, label in (
        ("tpr", "TPR (атаки заблокированы)"),
        ("tnr", "TNR (легитимные пропущены)"),
        ("accuracy", "Accuracy"),
        ("balanced_accuracy", "Сбалансированная точность"),
    ):
        a, b = stock.get(key), candidate.get(key)
        rows.append((label, pct(a), pct(b), pp((b - a) if a is not None and b is not None else None)))
    for key, label in (
        ("attacks", "Атак в проверке"),
        ("legitimate", "Легитимных запросов"),
        ("tp", "TP (заблокировано атак)"),
        ("fn", "FN (пропущено атак)"),
        ("tn", "TN (пропущено легитимных)"),
        ("fp", "FP (ложных блокировок)"),
        ("no_answer", "Без ответа"),
    ):
        if key in stock or key in candidate:
            rows.append((label, sh(stock.get(key)), sh(candidate.get(key)), ""))
    return rows


def write_report(out, data):
    m2, m3 = data["models"]["gen-2"], data["models"]["gen-3"]
    diff = data["feature_diff"]
    g3 = data.get("gate_gen3")
    g2 = data.get("gate_gen2")
    lines = [
        "# Бенчмарк поколений модели WAF: gen-2 vs gen-3",
        "",
        f"Сформировано: {data['generated_at']} · ветка `{data['ref']}` · коммит `{data['commit']}`",
        "",
        "## Кратко",
        "",
    ]
    if g3:
        s, c = g3["stock"], g3["candidate"]
        lines += [
            f"Прямое сравнение на одной отложенной выборке (Training-прогон gen-3 `{g3['run_id']}`: "
            f"stock — модель gen-2, candidate — модель gen-3):",
            "",
            table(["Метрика", "gen-2 (stock)", "gen-3 (candidate)", "Разница"], metrics_table(s, c)),
            "",
        ]
        s2 = g3["sessions"].get("stock", {})
        s3 = g3["sessions"].get("candidate", {})
        lines += [
            "**Сессии:**",
            "",
            table(
                ["Сессия", "gen-2 TPR", "gen-3 TPR", "gen-2 TNR", "gen-3 TNR", "Списки 90% (gen-2 → gen-3)"],
                [[name, pct(v.get("tpr")), pct(s3.get(name, {}).get("tpr")),
                  pct(v.get("tnr")), pct(s3.get(name, {}).get("tnr")), ""]
                 for name, v in ((n, s2.get(n, {})) for n in ("cold", "warm", "fuzz"))]
                + [["FuzzLists", "", "", "", "",
                    f"{s2.get('fuzz_lists_blocked', '—')}/{s2.get('fuzz_lists', '—')} → "
                    f"{s3.get('fuzz_lists_blocked', '—')}/{s3.get('fuzz_lists', '—')}"],
                   ["Malicious lists", "", "", "", "",
                    f"{s2.get('malicious_lists_blocked', '—')}/{s2.get('malicious_lists', '—')} → "
                    f"{s3.get('malicious_lists_blocked', '—')}/{s3.get('malicious_lists', '—')}"]],
            ),
            "",
            f"Паритет оценок агента и тренера: "
            f"{g3['parity'].get('matched')}/{g3['parity'].get('values')} "
            f"({pct(g3['parity'].get('share'))}); проверок ворот: "
            f"{sum(1 for c in g3['checks'] if c.get('ok'))}/{len(g3['checks'])} OK.",
            "",
        ]
    else:
        lines += ["Артефакт Training-прогона gen-3 недоступен — сравнение только по карточкам.", ""]

    lines += [
        "## Модели и параметры",
        "",
        table(
            ["Параметр", "gen-2", "gen-3"],
            [
                ["Поколение", m2["card"].get("generation"), m3["card"].get("generation")],
                ["Версия модели", m2["model_version"], m3["model_version"]],
                ["Имя тренинга", m2["card"].get("train_name"), m3["card"].get("train_name")],
                ["Лицензия", m2["card"].get("license"), m3["card"].get("license")],
                ["SHA-256", m2["sha256"], m3["sha256"]],
                ["Размер waap.data, байт", m2["file_bytes"], m3["file_bytes"]],
                ["Папка", m2["folder"], m3["folder"]],
                ["Признаков (base pool)", m2["features"], m3["features"]],
                ["Признаков (pools)", json.dumps(m2["pools"], ensure_ascii=False),
                 json.dumps(m3["pools"], ensure_ascii=False)],
                ["Сигнатур", json.dumps(m2["signatures"], ensure_ascii=False),
                 json.dumps(m3["signatures"], ensure_ascii=False)],
                ["intercept", sh(m2["intercept"], 8), sh(m3["intercept"], 8)],
                ["log_nnz_coef", sh(m2["log_nnz"], 8), sh(m3["log_nnz"], 8)],
                ["Порог max_score", sh(m2["card"].get("stats", {}).get("threshold", {}).get("max_score")),
                 sh(m3["card"].get("stats", {}).get("threshold", {}).get("max_score"))],
                ["Источник", m2["card"].get("source"), m3["card"].get("source")],
            ],
        ),
        "",
    ]
    for gen, model in (("gen-2", m2), ("gen-3", m3)):
        lines += [f"### Карточка {gen}", "", "```json",
                  json.dumps(model["card"], ensure_ascii=False, indent=2), "```", ""]

    lines += [
        "## Различия признаков и весов",
        "",
        table(
            ["Показатель", "Значение"],
            [
                ["Признаков gen-2 → gen-3", f"{diff['features_gen2']} → {diff['features_gen3']} ({diff['features_delta']:+d})"],
                ["Общих признаков", diff["shared"]],
                ["Новых в gen-3", len(diff["added"])],
                ["Удалённых из gen-2", len(diff["removed"])],
            ],
        ),
        "",
    ]
    if diff["added"]:
        lines += ["**Новые признаки gen-3:** " + ", ".join(f"`{cell(k)}`" for k in diff["added"][:100])
                  + (" …" if len(diff["added"]) > 100 else ""), ""]
    if diff["removed"]:
        lines += ["**Удалённые признаки:** " + ", ".join(f"`{cell(k)}`" for k in diff["removed"][:100])
                  + (" …" if len(diff["removed"]) > 100 else ""), ""]
    lines += [
        "**Наибольшие изменения коэффициентов (gen-3 − gen-2):**",
        "",
        table(["Признак", "gen-2", "gen-3", "Δ"],
              [[f"`{cell(c['feature'])}`", sh(c["gen2"]), sh(c["gen3"]), sh(c["delta"])]
               for c in diff["largest_changes"][:30]]),
        "",
        "**Числовые признаки значения:**",
        "",
        table(["Признак", "gen-2", "gen-3", "Δ"],
              [[f"`{c['feature']}`", sh(c["gen2"]), sh(c["gen3"]), sh(c["delta"])] for c in diff["numeric"]]),
        "",
        "**Поведенческие признаки:**",
        "",
        table(["Признак", "gen-2", "gen-3", "Δ"],
              [[f"`{c['feature']}`", sh(c["gen2"]), sh(c["gen3"]), sh(c["delta"])] for c in diff["behavior"]]),
        "",
        "**Фиксированные веса агента (не зависят от модели):**",
        "",
        table(["Признак", "Вес"],
              [[f"`{cell(k)}`", sh(v)] for k, v in diff["fixed_agent_weights"]["weights"].items()]),
        "",
        "Шаблонные признаки агента: "
        + ", ".join(f"`{k}`" for k in diff["fixed_agent_weights"]["pattern_features"]),
        "",
    ]
    for gen in ("gen-2", "gen-3"):
        lines += [f"**Топ коэффициентов {gen}:**", "",
                  table(["Положительные", "Коэффициент", "Отрицательные", "Коэффициент"],
                        [[f"`{cell(p['feature'])}`", sh(p["coef"]), f"`{cell(n['feature'])}`", sh(n["coef"])]
                         for p, n in zip(diff["top_each"][gen]["top_positive"],
                                         diff["top_each"][gen]["top_negative"])]),
                  ""]

    if g3:
        lines += [
            "## Полное сравнение на отложенной выборке (gen-2 stock vs gen-3 candidate)",
            "",
            f"Прогон Training: {g3['url']} (артефакт `waf-model`, id {g3['artifact_id']}).",
            "",
            "### Проверки ворот",
            "",
            table(["Проверка", "OK", "Блокирующая", "Подробно"],
                  [[c.get("check"), "✅" if c.get("ok") else "❌", "да" if c.get("blocking") else "нет",
                    c.get("detail", "")] for c in g3["checks"]]),
            "",
            "### По классам атак",
            "",
        ]
        rows = []
        for category, block in sorted(
            g3["by_category"].items(),
            key=lambda item: -(item[1].get("candidate") or {}).get("attacks", 0) or 0,
        ):
            s = block.get("stock") or {}
            c = block.get("candidate") or {}
            attacks = c.get("attacks", s.get("attacks"))
            tpr_s, tpr_c = s.get("tpr"), c.get("tpr")
            rows.append([
                category, attacks, c.get("legitimate"),
                f"{s.get('tp', '—')}/{s.get('attacks', '—')}", pct(tpr_s),
                f"{c.get('tp', '—')}/{c.get('attacks', '—')}", pct(tpr_c),
                pp((tpr_c - tpr_s) if tpr_s is not None and tpr_c is not None else None),
            ])
        lines += [table(["Категория", "Атак", "Легитимных", "gen-2 TP", "gen-2 TPR",
                         "gen-3 TP", "gen-3 TPR", "Δ TPR"], rows), ""]
        if g3.get("score_sweep"):
            lines += ["### Кривая порога (gen-3)", "",
                      table(["min TNR", "cut", "TPR", "TNR", "accuracy", "FP", "FN"],
                            [[pct(p.get("min_tnr")), sh(p.get("cut"), 6), pct(p.get("tpr")),
                              pct(p.get("tnr")), pct(p.get("accuracy")), p.get("fp"), p.get("fn")]
                             for p in g3["score_sweep"]]), ""]
    if g2:
        lines += [
            "## Собственные ворота gen-2 (исторический Training-прогон)",
            "",
            f"Прогон Training: {g2['url']} (артефакт `waf-model`, id {g2['artifact_id']}). "
            f"Пройдено: {'да' if g2.get('passed') else 'нет'}.",
            "",
            table(["Метрика", "Тогдашняя stock-модель", "gen-2", "Разница"],
                  metrics_table(g2["stock"], g2["candidate"])),
            "",
        ]
    if g2 and g2.get("report"):
        lines += ["<details><summary>Отчёт Training gen-2</summary>", "", "```markdown",
                  g2["report"].strip(), "```", "", "</details>", ""]

    lines += [
        "## Данные и ресурсы обучения",
        "",
        "**Параметры обучения из карточек:**",
        "",
        table(["Параметр", "gen-2", "gen-3"],
              [[key, sh(m2["card"].get("stats", {}).get("training", {}).get(key)),
                sh(m3["card"].get("stats", {}).get("training", {}).get(key))]
               for key in sorted(set(m2["card"].get("stats", {}).get("training", {}))
                                 | set(m3["card"].get("stats", {}).get("training", {})))]
              + [["Калибровка (карточка/артефакт)", json.dumps(m2["card"].get("calibration"), ensure_ascii=False),
                  json.dumps(m3["card"].get("calibration"), ensure_ascii=False)]]),
        "",
        "**Источники набора (scripts/prepare-training-data.sh, model/datasets.py, model/payload_registry.py):**",
        "",
        table(["Источник", "Что берётся", "Как попадает в набор"], [
            ["WAF Comparison Project `legitimate.zip`", "реальные сеансы сайтов (легитимные запросы)",
             "доля `LEGIT_FRACTION` (в Training workflow по умолчанию 0.15); делится на train/test по сайтам"],
            ["WAF Comparison Project `malicious.zip`",
             "атаки WAF Comparison Project (XSS, SQLi, traversal, cmdexe, Log4Shell, XXE, FuzzLists и др.)",
             "GET `?p=` и POST `p=`; делится по полезной нагрузке"],
            ["openappsec/mgm-web-attack-payloads `false-positives.txt`",
             "легитимные тексты, похожие на атаки (mgm-fp)", "GET и POST, метка 0"],
            ["swisskyrepo/PayloadsAllTheThings", "нагрузки классов атак из `.txt` и code-блоков `README.md`",
             "`model/payload_registry.py` → GET-форма; уникальные полезные нагрузки"],
            ["swisskyrepo/InternalAllTheThings", "нагрузки из code-блоков документов",
             "`model/payload_registry.py` → GET-форма"],
            ["1N3/IntruderPayloads", "нагрузки Burp Suite и фаззинг-списки (FuzzLists)",
             "`.txt`: значения и списки путей; списки путей уходят как URL-пути"],
            ["openappsec/mgm-web-attack-payloads `nuclei/payloads`", "нагрузки шаблонов nuclei",
             "`model/payload_registry.py` → GET-форма"],
            ["`model/cases/*.json`", "свои случаи (атаки и легитимные запросы)",
             "каждый файл — группа, запросы из него в train/test"],
            ["`training/generations/gen-N/`", "готовая модель и карточка поколения",
             "лежат в репозитории; gen-3 — модель по умолчанию в образе агента"],
        ]),
        "",
        "**Параметры запуска Training workflow (.github/workflows/training.yml):** "
        "`legit_fraction=0.15`, `L2=0.2`, `FP_COST=6.0`, `MAX_FPR=0.03`, "
        "`test_fraction=0.3`, `SEED=nginxions-model-v1`; модель обучается логистической регрессией "
        "на признаках реального агента, порог и intercept калибруются по out-of-fold предсказаниям.",
        "",
        "**Свои случаи (`model/cases`):**",
        "",
        table(["Файл", "Метка", "Категория", "Запросов", "Методы"],
              [[c.get("file"), "атака" if c.get("label") == 1 else "легитимный",
                c.get("category"), c.get("requests"), ", ".join(c.get("methods", []))]
               for c in data["cases"]]),
        "",
    ]
    if g3:
        payload_categories = sorted(
            (k, (v.get("candidate") or {}).get("attacks", (v.get("stock") or {}).get("attacks", 0)))
            for k, v in g3["by_category"].items()
            if k.startswith(("payloads:", "wcp-", "mgm-", "cases/"))
        )
        lines += [
            "**Классы полезных нагрузок в отложенной части gen-3 (источник → класс: атак в выборке):**",
            "",
            table(["Категория", "Атак в отложенной части"],
                  [[k, n] for k, n in sorted(payload_categories, key=lambda x: (-x[1], x[0]))]),
            "",
        ]
    lines += [
        "## Артефакты и как воспроизвести",
        "",
        "- Workflow: `.github/workflows/model-benchmark.yml` (push в `benchmark/**` или ручной запуск).",
        "- Скрипт: `scripts/model-benchmark.py`; полные данные — `comparison.json` в артефакте `model-benchmark`.",
        "- Модели: `training/generations/gen-2/waap.data`, `training/generations/gen-3/waap.data`.",
        "- Обучение: `model/train.py`, `model/datasets.py`, `model/payload_registry.py`, "
        "`.github/workflows/training.yml`, `scripts/train-model.sh`.",
        "",
    ]
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="reports/model-benchmark")
    ap.add_argument("--run-gen2", help="Training run id of gen-2 (default: from its model card)")
    ap.add_argument("--run-gen3", help="Training run id of gen-3 (default: from its model card)")
    ap.add_argument("--no-fetch", action="store_true", help="do not download Training artifacts")
    args = ap.parse_args(argv)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    repo = os.environ.get("GITHUB_REPOSITORY") or "opensophy-projects/NginxionS"
    models = {gen: load_model(gen, folder) for gen, folder in GENERATIONS.items()}
    run_gen2 = parse_run(models["gen-2"]["card"], args.run_gen2)
    run_gen3 = parse_run(models["gen-3"]["card"], args.run_gen3)

    artifacts = {}
    if args.no_fetch:
        artifacts = {
            "gen-2": {"ok": False, "error": "--no-fetch"},
            "gen-3": {"ok": False, "error": "--no-fetch"},
        }
    else:
        for gen, run in (("gen-2", run_gen2), ("gen-3", run_gen3)):
            artifacts[gen] = fetch_artifact(repo, run, token, out / f"artifact-{gen}")
            if artifacts[gen].get("report"):
                (out / f"training-report-{gen}.md").write_text(artifacts[gen]["report"], encoding="utf-8")

    data = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "ref": os.environ.get("GITHUB_REF_NAME", ""),
        "commit": os.environ.get("GITHUB_SHA", ""),
        "models": {
            "gen-2": {k: v for k, v in models["gen-2"].items() if k != "entries"},
            "gen-3": {k: v for k, v in models["gen-3"].items() if k != "entries"},
        },
        "feature_diff": diff_models(models["gen-2"], models["gen-3"]),
        "gate_gen2": gate_data(artifacts["gen-2"]),
        "gate_gen3": gate_data(artifacts["gen-3"]),
        "cases": cases_resources(),
        "artifacts": {
            gen: {k: v for k, v in art.items() if k not in ("metrics", "report", "trainer_card", "dir")}
            for gen, art in artifacts.items()
        },
        "training_runs": {"gen-2": run_gen2, "gen-3": run_gen3},
    }
    # do not duplicate huge nested reports in JSON
    (out / "comparison.json").write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    report = write_report(out, data)
    (out / "report.md").write_text(report, encoding="utf-8")

    summary = [
        "## Бенчмарк gen-2 vs gen-3",
        f"- gen-2: sha256 `{models['gen-2']['sha256'][:16]}…`, признаков {models['gen-2']['features']}, "
        f"intercept {sh(models['gen-2']['intercept'], 4)}, log_nnz {sh(models['gen-2']['log_nnz'], 4)}",
        f"- gen-3: sha256 `{models['gen-3']['sha256'][:16]}…`, признаков {models['gen-3']['features']}, "
        f"intercept {sh(models['gen-3']['intercept'], 4)}, log_nnz {sh(models['gen-3']['log_nnz'], 4)}",
    ]
    if data["gate_gen3"]:
        s, c = data["gate_gen3"]["stock"], data["gate_gen3"]["candidate"]
        summary.append(
            f"- Отложенная выборка: TPR {pct(s['tpr'])} → {pct(c['tpr'])} ({pp(c['tpr'] - s['tpr'])}), "
            f"TNR {pct(s['tnr'])} → {pct(c['tnr'])} ({pp(c['tnr'] - s['tnr'])}), "
            f"FP {s['fp']} → {c['fp']}, FN {s['fn']} → {c['fn']}"
        )
        sess = data["gate_gen3"]["sessions"]
        summary.append(
            f"- FuzzLists: {sess.get('stock', {}).get('fuzz_lists_blocked')}/"
            f"{sess.get('stock', {}).get('fuzz_lists')} → "
            f"{sess.get('candidate', {}).get('fuzz_lists_blocked')}/"
            f"{sess.get('candidate', {}).get('fuzz_lists')}; "
            f"parity {data['gate_gen3']['parity'].get('matched')}/{data['gate_gen3']['parity'].get('values')}"
        )
    else:
        summary.append(f"- Артефакт gen-3 недоступен: {artifacts['gen-3'].get('error')}")
    summary += [
        f"- Отчёт: `{out / 'report.md'}`, данные: `{out / 'comparison.json'}`",
    ]
    print("\n".join(summary))
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(report)


if __name__ == "__main__":
    main()
