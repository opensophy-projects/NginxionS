#!/usr/bin/env python3
"""Measure request-level operating points from held-out, precomputed scores."""
import argparse
import json
import math
from bisect import bisect_left
from pathlib import Path

from waapmodel import read_dump


def request_weights(labels, row_counts, observed_attacks, observed_legitimate_requests):
    """Give each visible attack and legitimate request equal total weight.

    A legitimate request may produce multiple feature rows; divide its request weight among them.
    Attacks without a feature row cannot contribute to either class weight, so they must not dilute
    the weight of the attacks that do have rows.
    """
    if len(labels) != len(row_counts):
        raise ValueError("labels and row_counts must have the same length")
    legit_request_weight = observed_attacks / max(observed_legitimate_requests, 1)
    return [1.0 if label else legit_request_weight / count for label, count in zip(labels, row_counts)]


def points(scored, min_tnr):
    """Yield the operating points that keep TNR >= min_tnr, from the strictest cut to the loosest.

    Tied scores stay together: a cut sits only between distinct scores, so two requests with the same
    score are either both blocked or both passed. A request without a score always passes (it is never
    counted as blocked), so it does not appear in the sweep."""
    pos = sorted(score for label, score in scored if label == 1)
    neg = sorted(score for label, score in scored if label == 0)
    if not pos or not neg:
        raise ValueError("Both request classes are required")
    finite = sorted({s for s in pos + neg if math.isfinite(s)}, reverse=True)
    if not finite:
        raise ValueError("No scored requests")
    for cut in (math.nextafter(finite[0], math.inf), *finite):
        tn = bisect_left(neg, cut)
        fn = bisect_left(pos, cut)
        tnr = tn / len(neg)
        if tnr < min_tnr:
            break
        tp, fp = len(pos) - fn, len(neg) - tn
        yield dict(cut=cut, tpr=tp / len(pos), tnr=tnr,
                   accuracy=(tn + tp) / (len(neg) + len(pos)),
                   tp=tp, tn=tn, fp=fp, fn=fn)


def operating_point(scored, min_tnr, min_tpr=0.70, min_accuracy=0.90):
    """The point at min_tnr that blocks the most attacks, then the fewest legitimate requests.

    Called with a series of min_tnr values it draws the TPR/TNR curve shown in the report."""
    best = None
    for point in points(scored, min_tnr):
        meets = point["tpr"] >= min_tpr and point["accuracy"] >= min_accuracy
        rank = (meets, point["tp"], -point["fp"])
        if best is None or rank > best[0]:
            best = (rank, {**point, "meets_targets": meets})
    if best is None:
        raise ValueError(f"no cut keeps TNR >= {min_tnr}")
    return best[1]


def best_utility(scored, min_tnr, fp_cost):
    """The cut with the best detection per false block: maximizes tp - fp_cost * fp with TNR >= min_tnr.

    fp_cost is how many missed attacks one false block is worth: 0 blocks every attack the TNR floor
    allows (the loosest cut), a high value keeps false blocks rare (the strictest cut). With
    min_tnr = 1 - max_fpr the floor is the false-positive budget the model may spend on detection.
    The score curve of real traffic is a staircase -- many requests share a score -- so the utility
    picks one of the few distinct cuts rather than a fraction of a tie."""
    best = None
    for point in points(scored, min_tnr):
        utility = point["tp"] - fp_cost * point["fp"]
        if best is None or utility > best[0] or (utility == best[0] and point["tnr"] > best[1]["tnr"]):
            best = (utility, point)
    if best is None:
        raise ValueError(f"no cut keeps TNR >= {min_tnr}")
    return best[1]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", required=True, type=Path)
    parser.add_argument("--dump", required=True, type=Path)
    args = parser.parse_args(argv)
    rows = read_dump(sorted(args.dump.glob("*.jsonl")))
    labels = {}
    with args.samples.open(encoding="utf-8") as f:
        for line in f:
            s = json.loads(line)
            labels[s["id"]] = s["label"]
    scored = [(labels[sid], max((r["score"] for r in rs), default=-math.inf))
              for sid, rs in rows.items() if sid in labels]
    for target in (0.995, 0.99, 0.985, 0.98, 0.975, 0.97, 0.96, 0.95, 0.93, 0.90):
        try:
            point = operating_point(scored, target)
        except ValueError:
            continue
        print(f"TNR >= {target:.3f}: TNR {point['tnr']:.4f} TPR {point['tpr']:.4f} "
              f"FP {point['fp']} FN {point['fn']}")


if __name__ == "__main__":
    main()
