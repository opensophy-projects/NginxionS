#!/usr/bin/env python3
"""Trains the open-appsec model of NginxionS: a sparse logistic regression over the keywords and keyword pairs the
agent itself found in each value (feature dump, openappsec/agent), in the agent's own format (waap.data, linear
model: model/waapmodel.py). docs/MODEL.md describes the whole cycle.

Input (from scripts/train-model.sh):
  samples.jsonl    the requests with labels and train/test split (model/datasets.py)
  dump/*.jsonl     what the agent with the stock model found in each value of each request
  verdicts.jsonl   what the agent with the stock model decided (model/replay.py)
  waap.data        the model of the image (openappsec/agent/components/security_apps/waap/resources/waap.data):
                   signatures stay, the scores are trained; a linear base model is where the training starts (its
                   weights are the prior of L2, a feature the training part never shows keeps its weight)

Labels of values: every value of a legitimate request is legitimate. Of an attack only the value that carries it
is known to be malicious: the value the stock model scored highest is taken as the attack, the other values of
that request are left out (neither label is certain for them).

Threshold: the agent blocks a request when the final score of a value reaches the threshold of the configured
confidence; the final score also weighs the source and learning. The threshold is measured on the stock model's
run (which max score separates the blocked requests from the passed ones) and the intercept is set so that, on
grouped out-of-fold predictions from the training part, the new model spends at most --max-fpr of the legitimate
requests on detection, and within that budget catches as many attacks as one false block is worth (--fp-cost).

  python3 model/train.py --samples samples.jsonl --dump dump --verdicts verdicts.jsonl --base waap.data --out out/
"""

import argparse
from collections import Counter
import copy
import datetime
import glob
import hashlib
import io
import json
import math
import sys
import tarfile
from pathlib import Path

import numpy as np
from scipy import optimize, sparse

sys.path.insert(0, str(Path(__file__).parent))
from evaluate import usable
from sweep import best_utility, request_weights
from waapmodel import (  # noqa: E402
    DEFAULT_COMBI_COEF,
    DEFAULT_KEYWORD_COEF,
    NUMERIC_FEATURE,
    TYPE_COMBINATION,
    TYPE_KEYWORD,
    TYPE_SPECIAL,
    Model,
    agent_weight,
    is_added_by_agent,
    load_waap_data,
    read_dump,
    save_waap_data,
)


def load_samples(path):
    samples = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = json.loads(line)
            samples[s["id"]] = {k: s[k] for k in ("label", "split", "source", "category", "group")}
    return samples


def load_verdicts(path):
    verdicts = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            v = json.loads(line)
            verdicts[v["id"]] = v
    return verdicts


def calibrate(samples, rows, verdicts):
    """the max score of a request at which the stock agent starts to block, and how well that rule explains the
    verdicts (1.0: the verdict is exactly 'max score >= threshold')"""
    pairs = []
    for sid, v in verdicts.items():
        if sid not in samples or not usable(v):
            continue
        score = max((r["score"] for r in rows.get(sid, [])), default=0.0)
        pairs.append((score, bool(v["blocked"])))
    if not pairs:
        raise SystemExit("no verdicts of the stock model")
    pairs.sort()
    total_blocked = sum(b for _, b in pairs)
    # threshold between pairs[i-1] and pairs[i]: everything from i on is predicted blocked
    best_t, best_ok = math.nextafter(pairs[-1][0], math.inf), len(pairs) - total_blocked
    passed_ok, blocked_after = 0, total_blocked
    for i, (score, blocked) in enumerate(pairs):
        if i == 0 or score != pairs[i - 1][0]:
            ok = passed_ok + blocked_after
            if ok > best_ok:
                best_t, best_ok = score, ok
        passed_ok += not blocked
        blocked_after -= blocked
    return best_t, best_ok / len(pairs)


def logit(score):
    p = min(max(score / 10.0, 1e-9), 1 - 1e-9)
    return math.log(p / (1 - p))


class Data:
    """values of the training part as a sparse 0/1 matrix over the features, plus what the agent adds itself"""

    def __init__(self, base):
        self.base = base
        self.index = {}
        self.seen_as_keyword = set()

    def fixed(self, feature):
        return self.base.type_of(feature) == TYPE_SPECIAL

    def build(self, values):
        """values: [(keywords, combinations)] -> (X, offset, log_nnz)"""
        indptr, indices = [0], []
        offset, nnz = [], []
        for keywords, combinations in values:
            cols, off = set(), 0.0
            # the numerical features of the value (len_*, words_*, specials_*) describe the value itself, not
            # the words of the signatures. They are counted apart: the number of the words is what the agent
            # weighs, and a value with three numerical features must not look richer than a value with three
            # words of an attack.
            words = [f for f in keywords if not NUMERIC_FEATURE.match(f)]
            numbers = [f for f in keywords if NUMERIC_FEATURE.match(f)]
            for f in words:
                self.seen_as_keyword.add(f)
            # NginxionS: the features the agent adds itself (the numerical ones, the indicators of the behavior
            # and the feature of a call of a function) are not words of the signatures: the agent does not build
            # the pairs of them (WaapScanner.cc). The trainer counts them the same way, or the pairs it fits are
            # not the pairs the agent builds.
            for f in [*words, *numbers, *combinations]:
                # NginxionS: the words whose weight the agent sets itself (the scanner of the paths, the fuzzer of
                # a dictionary, a call of a function) are fixed offsets, not fitted coefficients. Fitting them and
                # overwriting their weight afterwards made the behavior features explain the fuzzer attacks during
                # the fit and pushed the numerical features of ordinary values too far negative, which lost the
                # keyword attacks of GoTestWAF (docs/MODEL.md).
                weight = agent_weight(f)
                if weight is not None:
                    off += weight
                elif self.fixed(f):
                    off += DEFAULT_COMBI_COEF
                else:
                    cols.add(self.index.setdefault(f, len(self.index)))
            indices.extend(sorted(cols))
            indptr.append(len(indices))
            offset.append(off)
            # NginxionS: the agent counts every word of the model in the number of the non-zero features
            # (WaapScores.cc: coefArray holds the numerical features too), so the trainer counts them the same way:
            # otherwise the coefficient of log_nnz it fits is not the one the agent uses.
            nnz.append(math.log(len(words) + len(numbers) + len(combinations) + 1))
        return indptr, indices, np.array(offset), np.array(nnz)

    def matrix(self, indptr, indices):
        data = np.ones(len(indices))
        return sparse.csr_matrix((data, indices, indptr), shape=(len(indptr) - 1, len(self.index)))


def fit(X, offset, nnz, y, w, l2, prior=None):
    """weighted logistic regression; params = [coef..., intercept, log_nnz_coef]; L2 on the coefficients.
    prior: the params of the base model (a linear one); the fit starts from them and L2 pulls toward them instead of
    toward 0, so what the training part does not show keeps the weights of the base model."""
    n = X.shape[1]
    p0 = np.zeros(n + 2) if prior is None else np.asarray(prior, dtype=float)

    def loss(params):
        coef, b, c = params[:n], params[n], params[n + 1]
        z = X @ coef + b + c * nnz + offset
        # log(1 + exp(-y'z)) with y' = +-1, stable
        s = np.where(y > 0, 1.0, -1.0)
        m = -s * z
        lse = np.logaddexp(0, m)
        dc, dl = coef - p0[:n], c - p0[n + 1]
        value = np.dot(w, lse) + 0.5 * l2 * (np.dot(dc, dc) + dl * dl)
        g = w * (-s) * (1.0 / (1.0 + np.exp(-m)))
        grad = np.empty_like(params)
        grad[:n] = X.T @ g + l2 * dc
        grad[n] = g.sum()
        grad[n + 1] = np.dot(g, nnz) + l2 * dl
        return value, grad

    res = optimize.minimize(loss, p0.copy(), jac=True, method="L-BFGS-B", options={"maxiter": 2000})
    if not res.success:
        print(f"optimizer: {res.message}", file=sys.stderr)
    return res.x[:n], res.x[n], res.x[n + 1]


def group_folds(samples):
    """GroupKFold with up to five folds, balanced by the number of requests."""
    counts = Counter(s["group"] for s in samples.values())
    loads = [0] * min(5, len(counts))
    if len(loads) < 2:
        raise ValueError("Calibration needs at least two independent training groups")
    folds = {}
    for group in sorted(counts, key=lambda g: (-counts[g], g)):
        fold = min(range(len(loads)), key=loads.__getitem__)
        loads[fold] += counts[group]
        folds[group] = fold
    return folds


def fit_model(base, samples, rows, l2):
    # values of the training part and their labels
    data = Data(base)
    values, y, row_counts = [], [], []
    unseen_attacks = 0
    observed_attacks = observed_legitimate_requests = 0
    for sid, s in samples.items():
        rs = rows.get(sid, [])
        if s["label"] == 1:
            if not rs:
                unseen_attacks += 1
                continue
            top = max(rs, key=lambda r: r["score"])
            values.append((top["keywords"], top["combinations"]))
            y.append(1)
            row_counts.append(1)
            observed_attacks += 1
        else:
            if rs:
                observed_legitimate_requests += 1
            for r in rs:
                values.append((r["keywords"], r["combinations"]))
                y.append(0)
                row_counts.append(len(rs))
    if len(set(y)) != 2:
        raise ValueError("Both classes need feature observations in each fitting fold")
    # Balance only observations that actually enter the fit. Attacks without feature rows are reported
    # but cannot contribute to the loss; counting them here would down-weight every visible attack.
    weight = request_weights(y, row_counts, observed_attacks, observed_legitimate_requests)
    # Legitimate requests may have several values, each scaled so their request has equal total weight.
    indptr, indices, offset, nnz = data.build(values)
    X = data.matrix(indptr, indices)
    y, weight = np.array(y), np.array(weight)
    print(f"training: {X.shape[0]} values, {X.shape[1]} features, {int(y.sum())} attacks "
          f"({unseen_attacks} attacks without feature observations)", file=sys.stderr)

    prior = None
    if base.linear:
        # start from the base model: its coefficient of each feature, its intercept and log_nnz_coef
        prior = [base.coef(f, f not in data.seen_as_keyword) for f in sorted(data.index, key=data.index.get)]
        prior += [base.stats.get("intercept", 0.0), base.stats.get("log_nnz_coef", 0.0)]
    coef, intercept, log_nnz = fit(X, offset, nnz, y, weight, l2, prior)
    # the model: every feature of the stock model and every feature seen in training
    model = Model(copy.deepcopy(base.entries), {
        "false_positives": base.stats.get("false_positives", 0),
        "true_positives": base.stats.get("true_positives", 0),
        "intercept": float(intercept),
        "log_nnz_coef": float(log_nnz),
    })
    learned = {f: float(coef[i]) for f, i in data.index.items()}
    for feature in set(model.entries) | set(learned):
        entry = model.entries.setdefault(feature, {
            "false_positives": 0, "true_positives": 0, "score": 0.0,
            "type": TYPE_KEYWORD if feature in data.seen_as_keyword else TYPE_COMBINATION,
        })
        weight = agent_weight(feature)
        if weight is not None:
            # NginxionS: the word whose weight the agent sets itself (the scanner of the paths, the fuzzer of a
            # dictionary): the model does not weigh it (waapmodel.py, the same table on both sides).
            c = weight
        elif entry.get("type") == TYPE_SPECIAL:
            c = DEFAULT_COMBI_COEF
        elif feature in learned:
            c = learned[feature]
        elif base.linear and "coef" in entry:
            # never seen in training: the base model's weight stays
            c = entry["coef"]
        elif is_added_by_agent(feature):
            # NginxionS: a feature the agent adds itself is neutral for a model that does not know it
            # (ModelFeatures.h of the agent): the model of the image keeps its own decisions.
            c = 0.0
        else:
            # never seen in training: what the agent gives a feature it does not know
            c = DEFAULT_KEYWORD_COEF if entry.get("type") == TYPE_KEYWORD else DEFAULT_COMBI_COEF
        entry["coef"] = round(c, 8)
        # the agent takes score 0 and coef 0 of a pair for "not in the model": new_score is never 0
        entry["new_score"] = round(10.0 / (1.0 + math.exp(-c)), 8) or 1e-8

    stats = {"values": int(X.shape[0]), "features": int(X.shape[1]), "attacks": int(y.sum()),
             "legitimate": int(X.shape[0] - y.sum()), "attacks_without_keywords": unseen_attacks, "l2": l2}
    return model, learned, stats


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--samples", required=True)
    ap.add_argument("--dump", required=True, help="directory of the feature dump of the stock model's run")
    ap.add_argument("--verdicts", required=True, help="verdicts of the stock model's run")
    ap.add_argument("--base", required=True, help="waap.data of the image (the model of the image: the advanced "
                    "model of the image; a linear base model is the start of the training)")
    ap.add_argument("--l2", type=float, default=1.0, help="L2 regularization (default 1.0)")
    ap.add_argument("--max-fpr", type=float, default=0.03,
                    help="share of legitimate requests the model may block to gain detection (default 0.03)")
    ap.add_argument("--fp-cost", type=float, default=3.0,
                    help="how many missed attacks one false block is worth (default 3.0)")
    ap.add_argument("--name", default=datetime.date.today().isoformat(), help="model version suffix")
    ap.add_argument("--out", required=True, help="output directory")
    args = ap.parse_args(argv)
    if not 0.0 <= args.max_fpr < 1.0:
        ap.error("--max-fpr must be in [0, 1)")
    if args.fp_cost < 0.0:
        ap.error("--fp-cost must be non-negative")
    if args.l2 < 0.0:
        ap.error("--l2 must be non-negative")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    samples = load_samples(args.samples)
    rows = read_dump(sorted(glob.glob(str(Path(args.dump) / "*.jsonl"))))
    verdicts = load_verdicts(args.verdicts)
    base_doc = load_waap_data(args.base)
    base = Model.from_scores(base_doc["waap_scores"])

    train = {sid: s for sid, s in samples.items() if s["split"] == "train"
             and usable(verdicts.get(sid))}
    folds = group_folds(train)
    if any(s["group"] in folds for s in samples.values() if s["split"] == "test"):
        raise ValueError("A group appears in both training and test")
    margins = []
    for fold in sorted(set(folds.values())):
        fitting = {sid: s for sid, s in train.items() if folds[s["group"]] != fold}
        fold_model, _, _ = fit_model(base, fitting, rows, args.l2)
        threshold, _ = calibrate(fitting, rows, verdicts)
        for sid, s in train.items():
            if folds[s["group"]] == fold:
                score = max((fold_model.log_odds(r["keywords"], r["combinations"])
                             for r in rows.get(sid, [])), default=-math.inf)
                margins.append((s["label"], score - logit(threshold)))
    point = best_utility(margins, 1.0 - args.max_fpr, args.fp_cost)
    threshold, agreement = calibrate(train, rows, verdicts)
    model, learned, stats = fit_model(base, train, rows, args.l2)
    shift = -point["cut"]
    model.stats["intercept"] += shift
    print(f"Out-of-fold calibration: {point}; intercept shift {shift:+.5f}", file=sys.stderr)

    doc = copy.deepcopy(base_doc)
    doc["model_version"] = f"NginxionS {args.name}"
    doc["waap_scores"] = model.to_scores()
    waap = out / "waap.data"
    save_waap_data(doc, waap)
    with tarfile.open(out / "open-appsec-advanced-model.tgz", "w:gz") as tar:
        tar.add(waap, arcname="waap.data")

    # what the model does at the threshold on the held-out part, computed offline (the run through the agent
    # in scripts/train-model.sh is the measurement that counts)
    offline = {}
    for part in ("train", "test"):
        tp = fn = tn = fp = 0
        for sid, s in samples.items():
            if s["split"] != part or not usable(verdicts.get(sid)):
                continue
            m = max((model.score(r["keywords"], r["combinations"]) for r in rows.get(sid, [])), default=-math.inf)
            hit = m >= threshold
            if s["label"] == 1:
                tp += hit
                fn += not hit
            else:
                fp += hit
                tn += not hit
        tpr = tp / max(tp + fn, 1)
        tnr = tn / max(tn + fp, 1)
        offline[part] = {"tpr": tpr, "tnr": tnr, "balanced_accuracy": (tpr + tnr) / 2, "attacks": tp + fn,
                         "legitimate": tn + fp, "accuracy": (tp + tn) / max(tp + tn + fp + fn, 1), "fp": fp, "fn": fn}
    card = {
        "model_version": doc["model_version"],
        "trained": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "sha256": hashlib.sha256(waap.read_bytes()).hexdigest(),
        "threshold": {"max_score": threshold, "explains_stock_verdicts": agreement},
        "training": stats,
        "calibration": {"folds": len(set(folds.values())), "requests": len(margins), "shift": shift, **point},
        "params": {k: float(model.stats[k]) for k in ("intercept", "log_nnz_coef")},
        "offline": offline,
        "top_features": sorted(({"feature": f, "coef": round(learned[f], 4)} for f in learned),
                               key=lambda e: -abs(e["coef"]))[:40],
    }
    (out / "model-card.json").write_text(json.dumps(card, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(offline, indent=2), file=sys.stderr)


if __name__ == "__main__":
    main()
