"""Building blocks of detector v3: fast character model, percentiles, thresholds, rules."""
import numpy as np

from src.robust.features import END, START, UNK

BUDGET = 0.01
SMOOTH = 5                      # name layer = sum of name scores / (distinct names + SMOOTH)
RULES = ("and", "or", "name_only", "volume_only", "count_rule")


class Corpus:
    """Names as one array of character codes, so that character models run without a Python loop."""

    def __init__(self, subs):
        text = "".join(subs)
        cp = np.frombuffer(text.encode("utf-32-le", "surrogatepass"), dtype=np.uint32)
        self.chars, code = np.unique(cp, return_inverse=True)
        self.code = code.astype(np.int32)
        self.off = np.r_[0, np.cumsum([len(s) for s in subs])].astype(np.int64)

    def sequence(self, rows, table):
        """START + characters + END of the given names, and the start of each name in it."""
        n = self.off[rows + 1] - self.off[rows]
        start = np.r_[0, np.cumsum(n + 2)]
        seq = np.full(start[-1], -1, dtype=np.int64)
        seq[start[:-1]], seq[start[1:] - 1] = START, END
        inner = seq == -1
        pos = np.repeat(self.off[rows] - np.r_[0, np.cumsum(n)][:-1], n) + np.arange(n.sum())
        seq[inner] = table[self.code[pos]]
        return seq, start


class Bigram:
    """Same model as robust.features.BigramLM plus the rare-transition cut of tunnel.layers."""

    def __init__(self, corpus, rows):
        n = corpus.off[rows + 1] - corpus.off[rows]
        pos = np.repeat(corpus.off[rows] - np.r_[0, np.cumsum(n)][:-1], n) + np.arange(n.sum())
        present = np.unique(corpus.code[pos])
        v = len(present) + 3
        self.chars = corpus.chars[present]
        self.logp = None
        seq, start = corpus.sequence(rows, self._table(corpus))
        a, b = self._pairs(seq, start)
        counts = np.bincount(a * v + b, minlength=v * v).reshape(v, v).astype(float)
        self.logp = np.log2((counts + 1.0) / (counts.sum(axis=1, keepdims=True) + v))
        self.cut = np.quantile(self.logp[a, b], 0.05)

    def _table(self, corpus):
        table = np.full(len(corpus.chars), UNK, dtype=np.int64)
        i = np.searchsorted(self.chars, corpus.chars)
        ok = (i < len(self.chars)) & (self.chars[np.minimum(i, len(self.chars) - 1)] == corpus.chars)
        table[ok] = i[ok] + 3
        return table

    @staticmethod
    def _pairs(seq, start):
        keep = np.ones(len(seq) - 1, dtype=bool)
        keep[start[1:-1] - 1] = False                       # no transition between two names
        return seq[:-1][keep], seq[1:][keep]

    def features(self, corpus, rows=None, chunk=200_000):
        """Mean log2-probability and share of rare transitions of each name."""
        rows = np.arange(len(corpus.off) - 1) if rows is None else np.asarray(rows)
        table, out = self._table(corpus), np.empty((len(rows), 2))
        for lo in range(0, len(rows), chunk):
            seq, start = corpus.sequence(rows[lo:lo + chunk], table)
            v = self.logp[self._pairs(seq, start)]
            n = np.diff(start) - 1
            first = np.r_[0, np.cumsum(n)[:-1]]
            out[lo:lo + chunk, 0] = np.add.reduceat(v, first) / n
            out[lo:lo + chunk, 1] = np.add.reduceat((v < self.cut).astype(float), first) / n
        return out


class Percentile:
    """Share of the reference windows with a lower score; every network counts the same."""

    def __init__(self, scores, weights, nets):
        scores, w, nets = np.asarray(scores, float), np.asarray(weights, float).copy(), np.asarray(nets)
        for n in np.unique(nets):
            w[nets == n] /= w[nets == n].sum()
        order = np.argsort(scores, kind="stable")
        self.s = scores[order]
        self.cum = np.r_[0.0, np.cumsum(w[order])] / len(np.unique(nets))
        self.cum[-1] = 1.0

    def __call__(self, scores):
        return self.cum[np.searchsorted(self.s, np.asarray(scores, float), side="left")]


def weighted_fpr(alerts, weights):
    return float(np.sum(np.asarray(weights)[np.asarray(alerts, bool)]) / np.sum(weights))


def threshold(scores, weights, nets, budget=BUDGET):
    """Lowest t with weighted share(score >= t) <= budget in every network."""
    scores, weights, nets, t = np.asarray(scores, float), np.asarray(weights, float), np.asarray(nets), -np.inf
    for n in np.unique(nets):
        s, w = scores[nets == n], weights[nets == n]
        u, inv = np.unique(s, return_inverse=True)
        share = np.cumsum(np.bincount(inv, weights=w)[::-1])[::-1] / w.sum()      # share(score >= u)
        too_many = np.flatnonzero(share > budget + 1e-12)
        if len(too_many):
            t = max(t, np.nextafter(u[too_many[-1]], np.inf))
    return float(t)


def rule_scores(name, volume, count):
    """One score per rule; name and volume are percentiles."""
    return {"and": np.minimum(name, volume), "or": np.maximum(name, volume),
            "name_only": name, "volume_only": volume, "count_rule": np.asarray(count, float)}
