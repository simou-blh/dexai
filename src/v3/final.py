"""The final detector v3: all eight tools, three networks and the public names (docs/v3_plan.md, section 7).

Configuration: entry "final" of results/tables/v3_selection.json. Percentiles and
thresholds come from each network scored by models fitted on the other two.
"""
import numpy as np

from src.tunnel import layers as la
from src.v3.core import RULES, Corpus
from src.v3.pipeline import (NAME_CONFIGS, NETS, TOOLS, VOLUME_CONFIGS, Calibration, NameSet, fit_volume, others,
                             volume_layer)


class FinalV3:
    def __init__(self, data, seed, choice, keys=("suffix",)):
        self.seed, config, vol = seed, NAME_CONFIGS[choice["name"]], VOLUME_CONFIGS[choice["volume"]]
        layer = {}
        for n in NETS:
            s = NameSet(data, others((n,)), seed)
            layer[n] = s.layer(s.fit(TOOLS, config), n)
            del s
        self.parts, self.cal, self.volume = {}, {}, {}
        for key in keys:
            self.parts[key] = []
            for n in NETS:
                g, m = data.groups[n], fit_volume(data, TOOLS, others((n,)), vol, key)
                k = g.mask(key)
                self.parts[key].append((n, layer[n][k], volume_layer(data, m, n)[k], g.count[k], g.weight[k]))
            self.cal[key] = Calibration(self.parts[key])
            self.volume[key] = fit_volume(data, TOOLS, NETS, vol, key)
        s = NameSet(data, NETS, seed)
        self.lm, self.cols, self.features, self.model = s.lm, s.cols, s.features, s.fit(TOOLS, config)
        self.sizes = {"benign_names": sum(map(len, s.benign.values())), "tunnel_names": sum(map(len, s.tools.values()))}
        self.check = float(s.score(self.model, np.concatenate(list(s.benign.values()))).sum())

    def score_names(self, subs, static=None):
        """Scores of new, lower-case subdomain parts (0 when empty). static: their stored static features."""
        X = np.hstack([la.static_features(subs) if static is None else static, self.lm.features(Corpus(subs))]).astype(np.float32)[:, self.cols]
        p = self.model.predict_proba(X)[:, 1].astype(float)
        p[[len(s) == 0 for s in subs]] = 0.0
        return p

    def alerts(self, key, name_layer, features, count):
        """Alert of every rule for new windows; features = volume_features of these windows."""
        v = self.volume[key].predict_proba(features)[:, 1].astype(float)
        return self.cal[key].alerts(name_layer, v, count)

    def reference(self):
        """Numbers that a refit must reproduce exactly before anything is scored."""
        out = {"seed": self.seed, "features": "+".join(self.features), **self.sizes,
               "benign_score_sum": repr(self.check)}
        for key, cal in self.cal.items():
            out |= {f"{r}_threshold_{key}": repr(cal.thr[r]) for r in RULES}
            for n, name, vol, _, _ in self.parts[key]:
                out[f"name_sum_{key}_{n}"], out[f"volume_sum_{key}_{n}"] = repr(float(name.sum())), repr(float(vol.sum()))
        return out
