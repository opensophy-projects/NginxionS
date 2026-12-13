# WAF Model Tuning Guide

This document explains all tunable parameters for the NginxionS WAF model training pipeline
and what each can and cannot achieve. Read [§0](#0-what-the-real-numbers-show) first: the
keyword model has a hard ceiling, and most of the knobs only move the TPR/TNR trade-off, not the ceiling.

## 0. What the real numbers show

A full training run (`training/3rd-gen-payloads-418`) is the ground truth:

| | image model | new model (TNR 99.86%) | new model (TNR 98%) |
|---|---|---|---|
| attacks blocked (TPR) | 53.52% | 53.03% | **67.03%** |
| legitimate passed (TNR) | 98.56% | 99.87% | 98.00% |
| false blocks (FP) | 1272 | 119 | 1772 |
| missed attacks (FN) | 48421 | 48930 | **34346** |

Three facts follow from it:

1. **Retraining alone added no detection.** At a tight cut the new model's TPR matches the image
   model's (~53%); the extra TNR (99.87% vs 98.56%) does not turn into attacks caught. The gain
   shows up only when the cut is loosened. The agent scores a value from keywords, so the keyword
   set it can see bounds what any threshold can do.
2. **The only large win is the operating point.** Lowering the cut from TNR 99.86% to 98% blocks
   ~14 600 more attacks (TPR 53%→67%) for ~1 650 more false blocks (FP 127→1772, i.e. ~2% of
   legitimate traffic). That is a good security trade and it is now a parameter, not a hard-coded 99% floor.
3. **TPR 70–80% is not demonstrated by these runs.** The training card reports 78 407 of 162 549
   attacks without recorded feature rows. The dump records a row only when the agent reaches keyword
   scoring, so this count means the trainer had no keyword features to learn for those requests. It
   does **not** by itself establish whether the cause is URL path/header extraction, parser behavior,
   an early signature decision, or something else. Threshold, L2 and legitimate fraction cannot learn
   from absent rows. Diagnose these requests from the per-request CI logs first; if the missing
   feature really is path/header coverage, fix extraction in `openappsec/` before expecting those
   attacks to improve.

So the honest goal of tuning here is: **keep TNR acceptable and spend the false-block budget on
detection** (`--max-fpr` / `--fp-cost`). The aspirational 70% is reported as `target tpr (goal)`
but is not a release gate.

## Table of Contents
1. [Legitimate Fraction (`legit-fraction`)](#1-legitimate-fraction-legit-fraction)
2. [L2 Regularization](#2-l2-regularization)
3. [Threshold Drops](#3-threshold-drops)
4. [`max-tpr-drop`](#4-max-tpr-drop)
5. [Operating Point: `max-fpr` and `fp-cost`](#operating-point-max-fpr-and-fp-cost)
6. [Training Pipeline Parameters](#5-training-pipeline-parameters)
7. [Tuning Strategy](#6-tuning-strategy)
8. [Quick Reference Cheat Sheet](#quick-reference-cheat-sheet)

---

## 1. Legitimate Fraction (`legit-fraction`)

### What it is
The fraction of legitimate (benign) requests included in the training dataset.
It is a **dataset** knob: `--legit-fraction` of `model/datasets.py`, set through `LEGIT_FRACTION` in the
workflow's dataset step. `scripts/train-model.sh` does not read it — it only consumes the resulting set.

### Default values
| Context | Old Default | New Default | Change |
|---------|-------------|-------------|--------|
| `model/datasets.py` | `0.15` | `0.3` | +100% |
| `.github/workflows/training.yml` | `0.15` | `0.3` | +100% |
| `scripts/test-no-payloads.sh` | `0.15` | `0.3` | +100% |

### Why it matters
- **Higher fraction = more legitimate data** for the model to learn from
- Better **TNR (True Negative Rate)** — fewer false positives/blocks
- Helps the model distinguish attack patterns from normal traffic
- More legitimate data → more stable threshold calibration

### How it works
`datasets.py` samples `fraction` of legitimate groups from `wcp-legitimate.zip` while taking
all malicious payloads. The train/test split is then done by group (never by individual request).

```bash
# Example: generate a dataset with a 30% legitimate fraction
python3 model/datasets.py \
  --legit legitimate.zip \
  --legit-fraction 0.3 \
  --payloads model/payloads.jsonl \
  --mgm path/to/mgm-web-attack-payloads/nuclei \
  --out samples.jsonl
```

### Impact on metrics
The legitimate fraction mostly moves TNR, not the detection ceiling. The measured run used `0.3`
and reached 53% TPR at the strict cut and 67% at a 2% false-block budget; the operating point
(`max-fpr` / `fp-cost`), not this fraction, decides which of the two you get. Treat any table of
"TPR by legit-fraction" as an expectation to verify per run, not as a known result.

---

## 2. L2 Regularization

### What it is
L2 regularization strength for the logistic regression model in `model/train.py`.
Controlled by `--l2` flag (default now `0.2`, was `0.4`/`0.5`).

### Purpose
- **Prevents overfitting** by keeping model weights small
- **Controls model complexity** — higher L2 = simpler model
- **Balances bias-variance tradeoff** for the sparse keyword matrix

### Default change
| File | Old Default | New Default | Rationale |
|------|-------------|-------------|-----------|
| `model/train.py` | `1.0` | `0.2` | More sensitive to attacks |
| `.github/workflows/training.yml` | `0.4` | `0.2` | CI default |
| `scripts/train-model.sh` | `0.5` | `0.2` | Script default |

### How to tune
**Lower L2** → model captures more features → **TPR may increase** but risk of overfitting
**Higher L2** → model smoother, closer to base model → **TNR more stable** but TPR may drop

### Recommended values to try
```
L2 = 1.0  (very high, stable, TNR-focused)
L2 = 0.5  (moderate, baseline)
L2 = 0.2  (low, attack-sensitive, current default)
L2 = 0.1  (very low, max TPR potential)
L2 = 0.01 (minimal regularization, risk overfit)
L2 = 0.001 (almost no reg, likely overfit)
```

### How to test different L2 values
```bash
# Run training with specific L2
NGINXIONS_FEATURES_DIR=/path/to/features \
  scripts/train-model.sh \
  SAMPLES=model/samples_improved.jsonl \
  L2=0.1   # try this value
```

After training, check `work/metrics.json` and `work/report.md` for:
- `candidate.tpr` — target: >= 70%
- `candidate.tnr` — target: >= 99%
- `candidate.balanced_accuracy` — target: >= stock value

---

## 3. Threshold Drops

### `max-tnr-drop` (MAX_TNR_DROP)
Maximum allowed drop in TNR compared to the stock model, in percentage points.

| File | Old Value | New Value | Effect |
|------|-----------|-----------|--------|
| `.github/workflows/training.yml` | `0.0065` | `0.02` | 2 pp |
| `model/evaluate.py` | `0.002` | `0.02` | 2 pp |

### What it means
- Stock model TNR: **98.56%**
- New model must maintain TNR >= `98.56% - max-tnr-drop`
- **Stricter** = fewer false blocks but harder to improve TPR
- **Looser** = easier to get TPR but more false blocks

### Typical values
| Value | Meaning | TNR requirement |
|-------|---------|-----------------|
| `0.005` (0.5 pp) | Strict | >= 98.06% |
| `0.01` (1 pp) | Moderate | >= 97.56% |
| `0.02` (2 pp) | Lax (default) | >= 96.56% |

The default is 2 pp because the one real win (blocking ~14 600 more attacks) costs ~0.56 pp of TNR:
the operating point drops from TNR 99.86% to 98.00%. A 0.65 pp allowance is enough for that jump, a
0.2 pp one is not.

---

## 4. `max-tpr-drop`

### What it is
Maximum allowed drop in TPR compared to the stock model.

### Stock model TPR: **53.52%**
- New model must maintain TPR >= `53.52% - max-tpr-drop`
- With `0.005` (0.5 pp): TPR >= **53.02%**

### Purpose
Prevents model from *drastically* worse attack detection than the current stock model.
Since our new model already achieves 67.22% TPR, this constraint is easily met.

---

## Operating Point: `max-fpr` and `fp-cost`

These two decide **where on the TPR/TNR curve the model sits**, and they replaced a hard-coded
`TNR >= 99%` floor that pinned the model to the strictest cut.

- **`max-fpr`** (`train.py --max-fpr`, default `0.03`) — the false-positive budget: the model may block
  at most this share of legitimate requests to gain detection. It is the TNR floor for the calibration
  (`min_tnr = 1 - max_fpr`). The evaluate gate checks the same number as `false block rate`.
- **`fp-cost`** (`train.py --fp-cost`, default `3.0`) — how many missed attacks one false block is worth.
  The calibration picks the cut that maximises `TP - fp-cost * FP` inside the budget. `0` means "block
  everything the budget allows", a very high value means "only block when free".

On the run of §0 the curve is a staircase (many requests share a score), so the practical choices are:

| `max-fpr` | cut | TNR | TPR | FP | FN |
|---|---|---|---|---|---|
| 0.0014 (99.86% TNR) | strictest | 99.86% | 53% | 127 | 48 972 |
| **0.02 (98% TNR)** | loose | **98.00%** | **67%** | 1772 | 34 346 |

There is nothing between them: ~1 645 legitimate requests and ~14 600 attacks sit at almost the same
score. The default `0.03` budget lets the calibration take the loose cut (it stays under 2% FPR).

---

## 5. Training Pipeline Parameters

### `scripts/train-model.sh` key parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `SAMPLES` | required | Labelled set from `model/datasets.py` |
| `L2` | `0.2` | L2 regularization (lower = more sensitive) |
| `MAX_TNR_DROP` | `0.02` | TNR drop allowed in the release gate |
| `MAX_TPR_DROP` | `0.005` | TPR drop allowed in the release gate |
| `MAX_FPR` | `0.03` | False-block budget of the calibration |
| `FP_COST` | `3.0` | Missed attacks one false block is worth |
| `TARGET_TNR` | `0.97` | TNR floor in the release gate |
| `TARGET_TPR` | `0.70` | Detection goal, reported but not gating |
| `WORKERS` | `16` | Parallel clients in `model/replay.py` |
| `MODEL_NAME` | UTC date | Model version tag |

### `.github/workflows/training.yml` inputs

| Input | Default | Description |
|-------|---------|-------------|
| `legit_fraction` | `0.3` | Share of legitimate WCP requests (dataset step) |
| `l2` | `0.2` | L2 regularization |
| `max_tnr_drop` | `0.02` | Max TNR drop in pp |
| `max_tpr_drop` | `0.005` | Max TPR drop in pp |
| `max_fpr` | `0.03` | False-block budget |
| `fp_cost` | `3.0` | Missed attacks one false block is worth |
| `target_tpr` | `0.70` | Detection goal (reported, not gating) |
| `wcp_data` | URL | WAF Comparison Project data source |

### How to run locally with custom params
```bash
# Method 1: environment variables (they must precede the command)
SAMPLES=model/samples_improved.jsonl L2=0.1 MAX_TNR_DROP=0.02 MAX_FPR=0.03 scripts/train-model.sh

# Method 2: workflow_dispatch inputs in the GitHub Actions UI or via the API
```

---

## 6. Tuning Strategy

### What tuning can and cannot do
The keyword model's detection is capped by what the agent extracts (see §0). The knobs below move
the operating point and the FP/detection balance, not the ceiling. Target: the best `TP` for the
`max-fpr` budget you accept, with TNR not collapsing.

### Phase 1: Pick the false-block budget
```bash
# default: 3% FPR budget, false block worth 3 missed attacks
SAMPLES=model/samples_improved.jsonl scripts/train-model.sh
# Check: work/report.md (the TNR/TPR sweep table), work/metrics.json
```
This selects the loose cut and gives roughly TPR ~67%, TNR ~98%, FP ~1 700 on the current set.

### Phase 2: Trade detection for fewer false blocks
```bash
# fewer false blocks, less detection:
MAX_FPR=0.005 FP_COST=10 SAMPLES=model/samples_improved.jsonl scripts/train-model.sh
# more detection, more false blocks:
MAX_FPR=0.05 FP_COST=1 SAMPLES=model/samples_improved.jsonl scripts/train-model.sh
```
Lower `FP_COST` (or raise `MAX_FPR`) lets the calibration drop the cut further; raise `FP_COST` to sit
at the strict cut (TPR ~53%, FP ~130). The report's sweep shows every option on the held-out set.

### Phase 3: L2 and legit-fraction (small effects)
```bash
L2=0.1 SAMPLES=model/samples_improved.jsonl scripts/train-model.sh   # slightly sharper weights
# the legitimate share is a dataset knob, not a trainer knob:
python3 model/datasets.py --legit-fraction 0.5 --out samples_improved.jsonl ...
```
These change the weights, not the features, so expect single-point effects, not a new ceiling.

### Phase 4: The real lever — agent-side features
TPR 70–80% may need new agent-side features, not new weights:
- First inspect the false-negative IDs in the per-request CI logs and classify why they had no feature
  rows (path/header not parsed, parser error, no keywords, request rejected before scanning, etc.).
- If missing path/header extraction is confirmed, teach the agent's deep parser to expose those values
  to keyword scoring, while adding false-positive tests for legitimate URLs and headers.
- `target tpr (goal)` is reported separately from blocking release checks: the goal is aspirational
  until new agent features are implemented and validated.

### Phase 5: Data expansion (only helps a little)
- More payloads help only where the agent already extracts a value.
- `model/cases/` is the place to add real bypasses that do produce keywords.

---

## 7. Metrics Monitoring

After each training run, check these key indicators:

### Report (`work/report.md`)
```
Модель WAF: ❌ не выпускается (or ✅ можно выпускать)

| | Stock | Новая модель |
|---|---|---|
| атаки заблокированы (TPR) | 53.53% | 67.22% |
| легитимные пропущены (TNR) | 98.59% | 97.87% |
| сбалансированная точность | 76.06% | 82.55% |
| ложные блокировки | 639 | 964 |
| пропущенные атаки | 48 415 | 34 145 |
```

### Metrics JSON (`work/metrics.json`)
Key fields and the release gate (`model/evaluate.py`):
- `candidate.tpr` — attacks blocked. Gate: not below stock − `max-tpr-drop`. Goal: `--target-tpr` (70%,
  reported as `target tpr (goal)`, not blocking).
- `candidate.tnr` — legitimate passed. Gate: not below stock − `max-tnr-drop` (2 pp) and `>= --target-tnr` (97%).
- `candidate.fp / (fp + tn)` — false-block rate. Gate: `<= --max-fpr` (3%).
- `candidate.balanced_accuracy` — gate: `>= stock`.
- `candidate.fn` — missed attacks. Gate: `< stock`.
- `parity.share` — agent/model score parity (gate: `>= 99.9%`).
- `inspected` — keyword inspection coverage (gate: `>= 99.5%`).
- `answers` — paired requests from both agents (gate: `>= 99%`).

### Score Sweep (`work/report.md` — last section)
Shows TPR at different TNR targets, computed from the new model's held-out scores (real run):
```
| Цель TNR | Расчётный TNR | Расчётный TPR | FP | FN |
|---|---|---|---|---|
| 98.00% | 98.00% | 67.03% | 1772 | 34346 |
| 98.50% | 99.86% | 52.99% | 127 | 48972 |
| 99.00% | 99.86% | 52.99% | 127 | 48972 |
```

Note the gap between 98.00% and 98.50%: there is no cut that keeps TNR between them — the score
distribution is a staircase and ~1 645 legitimate requests share one score. The model sits on either
side of it, never in between.

**Goal**: choose the cut with the best `TP − fp-cost·FP` inside the `max-fpr` budget (the report shows
the options; §0 explains why TPR cannot climb past ~67% with keywords alone).

---

## Quick Reference Cheat Sheet

```bash
# Generate the labelled set
python3 model/datasets.py \
  --payloads model/payloads.jsonl \
  --mgm rfrns/mgm-web-attack-payloads/main/nuclei \
  --cases model/cases \
  --test-fraction 0.3 \
  --legit-fraction 0.3 \
  --out samples.jsonl

# Train and evaluate (environment must precede the command)
SAMPLES=samples.jsonl L2=0.2 MAX_FPR=0.03 FP_COST=3 scripts/train-model.sh

# Check results
cat work/report.md        # overview, checks and the TNR/TPR sweep
cat work/metrics.json     # precise numbers
```

### Expected results

| Milestone | TPR | TNR | Note |
|-----------|-----|-----|------|
| image model | ~53% | ~98.6% | reference |
| new model, strict cut | ~53% | ~99.9% | no detection gained |
| new model, `max-fpr` 0.03 | ~67% | ~98% | **the real gain**: ~14 600 fewer missed attacks |
| 70–80% TPR | — | — | needs agent-side features (§0), not new weights |

---

## Where each knob lives

| File | Controls |
|------|----------|
| `model/sweep.py` | `operating_point` (sweep curve) and `best_utility` (calibration cut), `request_weights` |
| `model/train.py` | `--l2`, `--max-fpr`, `--fp-cost`; class weights balanced over observed requests |
| `model/evaluate.py` | release gate: TNR/TPR drop, `--target-tnr`, `--max-fpr`, missed attacks; `--target-tpr` is reported, not gating |
| `scripts/train-model.sh` | passes `L2`, `MAX_FPR`, `FP_COST`, `TARGET_TNR`, `TARGET_TPR`, `MAX_TNR_DROP`, `MAX_TPR_DROP` |
| `model/test_model.py` | calibration (`best_utility`), sweep ties, request weights, group folds |

---
