"""The final detector v6: rule "final" of v6_selection.json, whitelist from the four development networks.

Running this module writes results/tables/v6_final_reference.json, which the blind test
must reproduce exactly:  python -m src.v6.final
"""
import hashlib
import json

import pandas as pd

from src.data.build_v6_tables import folder
from src.data.inspect_quality import OUT_DIR
from src.tunnel.pipeline import write_json
from src.v6.core import RULES, Networks, label
from src.v6.select import NETS

REFERENCE = OUT_DIR / "v6_final_reference.json"
WITH_INFO = {"stats": ("rare_3", "info"), "m": 1, "k": 6, "n": 12}   # comparison only: info failed the shortcut check


class FinalV6:
    def __init__(self):
        data = Networks(pd.read_parquet(folder() / "benign.parquet"))
        self.rule = RULES[json.loads((OUT_DIR / "v6_selection.json").read_text(encoding="utf-8"))["final"]["rule"]]
        self.whitelist = data.whitelist(NETS)
        own = {r["site"]: [r["units"], r["false_alarms"]] for n in NETS for r in data.false_alarms(n, self.rule, frozenset())}
        self.reference = {"rule": label(self.rule), "whitelisted_domains": len(self.whitelist),
                          "whitelist_sha256": hashlib.sha256("\n".join(sorted(self.whitelist)).encode()).hexdigest(),
                          "limits": data.level, "development_units_and_alerts_without_whitelist": own}

    def methods(self):
        """Method -> (rule, whitelist). Only "v6" decides."""
        return {"v6": (self.rule, self.whitelist), "v6_no_whitelist": (self.rule, frozenset()),
                "v6_no_persistence": ({**self.rule, "k": 1, "n": 1}, self.whitelist), "v6_with_info": (WITH_INFO, self.whitelist)}

    def check(self):
        if json.loads(json.dumps(self.reference)) != json.loads(REFERENCE.read_text(encoding="utf-8")):
            raise SystemExit("the final detector v6 is not reproduced; stop")


if __name__ == "__main__":
    write_json(REFERENCE, FinalV6().reference)
    print(REFERENCE.read_text(encoding="utf-8"))
