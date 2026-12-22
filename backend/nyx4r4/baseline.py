"""Per-site and device type novelty scoring. JSON data only, no executable models."""

import math
import random
from statistics import mean, pstdev
from .db import get_db, j, unj
from .security import utcnow

NAMES = ("payload bytes", "field count", "command length", "transfer bytes", "destination port", "severity")


def features(raw, severity):
    def number(name):
        try:
            return max(0, min(int(raw.get(name, 0)), 10**12))
        except (ValueError, TypeError, OverflowError):
            return 0

    return [
        math.log1p(x)
        for x in (
            len(j(raw)),
            len(raw),
            len(str(raw.get("command", ""))),
            number("bytes"),
            number("dst_port"),
            severity,
        )
    ]


def fit(rows):
    if not 32 <= len(rows) <= 512:
        raise ValueError("Select 32–512 known normal events")
    center = [mean(c) for c in zip(*rows)]
    scale = [max(0.25, pstdev(c)) for c in zip(*rows)]
    data = [[(x - m) / s for x, m, s in zip(row, center, scale)] for row in rows]
    # Power iteration for a tied linear encoder/decoder with one latent dimension.
    axis = [1 / math.sqrt(len(center))] * len(center)
    for _ in range(10):
        coords = [sum(a * x for a, x in zip(axis, row)) for row in data]
        vec = [sum(a * x for a, x in zip(coords, c)) for c in zip(*data)]
        norm = math.hypot(*vec)
        if not norm:
            break
        axis = [v / norm for v in vec]
    rng = random.Random(71)

    def split(points, depth):
        if depth == 6 or len(points) < 2:
            return len(points)
        dims = [i for i, c in enumerate(zip(*points)) if min(c) < max(c)]
        if not dims:
            return len(points)
        index = rng.choice(dims)
        col = [p[index] for p in points]
        cut = rng.uniform(min(col), max(col))
        return [
            index,
            cut,
            split([p for p in points if p[index] < cut], depth + 1),
            split([p for p in points if p[index] >= cut], depth + 1),
        ]

    trees = [split(rng.sample(data, min(len(data), 64)), 0) for _ in range(12)]
    # One-class decision tree. Each split separates an outer region from the
    # remaining accepted box. Margins are learned from each baseline dimension.
    bounds = [[min(c) - 2, max(c) + 2] for c in zip(*data)]
    # Fit an axis-aligned decision tree against perturbed baseline examples.
    # Leaves identify departures from known ranges, not malware labels.
    training = [(x, False) for x in data]
    for i, (lo, hi) in enumerate(bounds):
        for row in rng.sample(data, 16):
            for limit in (lo - 2, hi + 2):
                sample = row.copy()
                sample[i] = limit
                training.append((sample, True))

    def tree(samples, remaining):
        positives = sum(flag for x, flag in samples)
        if not positives or not remaining or positives == len(samples):
            return int(positives > len(samples) / 2)

        def impurity(rows):
            n = len(rows)
            hits = sum(label for x, label in rows)
            return hits * (n - hits) / max(n, 1)

        def loss(pair):
            i, d = pair
            return impurity([p for p in samples if p[0][i] < d]) + impurity(
                [p for p in samples if p[0][i] >= d]
            )

        i, d = min(remaining, key=loss)
        rest = [pair for pair in remaining if pair != (i, d)]
        return [
            i,
            d,
            tree([p for p in samples if p[0][i] < d], rest),
            tree([p for p in samples if p[0][i] >= d], rest),
        ]

    classifier = tree(training, [(i, d) for i, b in enumerate(bounds) for d in b])
    return dict(
        version=1,
        classifier=classifier,
        center=center,
        scale=scale,
        axis=axis,
        bounds=bounds,
        trees=trees,
        trained=utcnow(),
        samples=len(rows),
        features=NAMES,
    )


def score(model, values):
    z = [(x - m) / s for x, m, s in zip(values, model["center"], model["scale"])]
    axis = model["axis"]
    latent = sum(a * x for a, x in zip(axis, z))
    error = math.hypot(*(x - a * latent for x, a in zip(z, axis)))
    outside = [name for name, x, (lo, hi) in zip(NAMES, z, model["bounds"]) if not lo <= x <= hi]
    paths = []
    for node in model["trees"]:
        depth = 0
        while isinstance(node, list):
            depth += 1
            node = node[2 if z[node[0]] < node[1] else 3]
        paths.append(depth + 2 * math.log(max(1, node)))
    isolation = 2 ** (-mean(paths) / 7)
    leaf = model["classifier"]
    while isinstance(leaf, list):
        leaf = leaf[2 if z[leaf[0]] < leaf[1] else 3]
    return {
        "classifier": leaf,
        "votes": leaf + int(error > 5) + int(isolation > 0.68),
        "outside": outside,
        "reconstruction": round(error, 3),
        "isolation": round(isolation, 3),
    }


def scope(site, device):
    return j([site or "Unassigned", device or "workstation"])


def train(tenant, site, device):
    rows = get_db().query(
        "SELECT e.raw_json,e.severity FROM events e JOIN assets a ON a.id=e.asset_id AND a.tenant_id=e.tenant_id WHERE e.tenant_id=? AND coalesce(nullif(a.site,''),'Unassigned')=? AND a.asset_type=? AND length(e.raw_json)<=32768 AND NOT EXISTS (SELECT 1 FROM alert_events l WHERE l.event_id=cast(e.id AS TEXT)) ORDER BY e.id DESC LIMIT 512",
        (tenant, site, device),
    )
    return fit([features(unj(r["raw_json"], {}), r["severity"]) for r in rows])
