"""The final detector v5: entry "final" of v5_selection.json, whitelist and rules from all three networks.

Running this module writes results/tables/v5_final_reference.json, which a blind test
must reproduce exactly:  python -m src.v5.final
"""
import hashlib
import json

from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v3.pipeline import NETS
from src.v5.core import CONFIGS, Detector, count_threshold, label
from src.v5.pipeline import false_alarms, load

REFERENCE = OUT_DIR / "v5_final_reference.json"


class FinalV5:
    def __init__(self):
        data, _ = load()
        config = CONFIGS[json.loads((OUT_DIR / "v5_selection.json").read_text(encoding="utf-8"))["final"]["config"]]
        if config["family"] != "rule":
            raise SystemExit("the final detector was expected to be a rule; extend this module first")
        self.detector = Detector(data, config, NETS)
        self.raw = count_threshold(data, "n_24", NETS, 0.005)
        self.count = count_threshold(data, "count24", NETS, 0.01)
        own = {r["site"]: [r["units"], r["false_alarms"]] for n in NETS
               for r in false_alarms(data, n, Detector(data, config, NETS, use_whitelist=False).alerts)}
        self.reference = {"config": label(config), "whitelisted_domains": len(self.detector.whitelist),
                          "whitelist_sha256": hashlib.sha256("\n".join(sorted(self.detector.whitelist)).encode()).hexdigest(),
                          "raw_threshold": self.raw, "count_rule_threshold": self.count,
                          "reference_levels": {s: v.tolist() for s, v in data.level.items()},
                          "development_units_and_alerts_without_whitelist": own}

    def methods(self):
        """Method -> function(units, level, names=None)."""
        out = {"v5": self.detector.alerts, "v5_no_whitelist": lambda x, level, names=None: self.detector.alerts(x, level)}
        for name, column, t in (("raw", "n_24", self.raw), ("count_rule", "count24", self.count)):
            out[name] = lambda x, level, names=None, c=column, t=t: x[c].to_numpy(float) >= t
        return out

    def check(self):
        if json.loads(json.dumps(self.reference)) != json.loads(REFERENCE.read_text(encoding="utf-8")):
            raise SystemExit("the final detector v5 is not reproduced; stop")


if __name__ == "__main__":
    write_json(REFERENCE, FinalV5().reference)
    print(REFERENCE.read_text(encoding="utf-8"))
