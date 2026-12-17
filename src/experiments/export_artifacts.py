"""Export fitted models, calibrators and thresholds for the dashboard.

Models are fitted on train; calibrators on clean val; thresholds follow the same
policies as experiments.reliability (A: clean val, B: val + perturbed val).
Output: models/dexai_artifacts.joblib (git-ignored).

Run from the project root:  python -m src.experiments.export_artifacts
"""
import warnings

import joblib
import numpy as np
import pandas as pd

from src.data.inspect_quality import ROOT, load_config
from src.experiments.distribution_shift import BUILDERS
from src.experiments.reliability import TARGET_RISK, VAL_SHIFTS
from src.experiments.stress_shift import apply_shift, case_insensitive_frame, reference_stats
from src.reliability.calibration import METHODS, Calibrator
from src.reliability.selective_classification import select_threshold

warnings.filterwarnings("ignore", category=FutureWarning)


def fit_artifacts(cfg, models=None, df=None):
    """Fit models (train), calibrators (clean val) and thresholds A/B (val).

    `models` limits the fit to some names of BUILDERS (default: all).
    """
    seed = cfg["random_seed"]
    gs = cfg["selective_classification"]["threshold_grid"]
    taus = np.round(np.arange(gs["start"], gs["stop"] + 1e-9, gs["step"]), 3).tolist()
    taus += [0.995, 0.999]
    if df is None:
        df = pd.read_parquet(ROOT / cfg["paths"]["processed_dir"] / "dns_features.parquet")
    ci = case_insensitive_frame(df)
    tr, va = (df["split_id"] == s for s in ("train", "val"))
    Xtr, ytr = ci[tr].to_numpy(float), df.loc[tr, "label"].to_numpy()
    Xva, yva = ci[va].to_numpy(float), df.loc[va, "label"].to_numpy()
    ref = reference_stats(Xtr, ytr)
    val_sets = [Xva] + [apply_shift(Xva, yva, k, lv, ref, seed + i)
                        for i, (k, lv) in enumerate(VAL_SHIFTS, start=1)]
    yv_all = np.concatenate([yva] * len(val_sets))

    art = {"features": list(ci.columns), "models": {}, "calibrators": {},
           "tau_A": {}, "tau_B": {}, "target_risk": TARGET_RISK}
    for mname, build in BUILDERS.items():
        if models is not None and mname not in models:
            continue
        print(f"fitting {mname} ...", flush=True)
        model = build(cfg, seed)
        model.fit(Xtr, ytr)
        raw = [model.predict_proba(X)[:, 1] for X in val_sets]
        cals = {m: Calibrator(m).fit(raw[0], yva) for m in METHODS}
        art["models"][mname] = model
        art["calibrators"][mname] = cals
        for m in METHODS:
            pv = [cals[m].predict(r) for r in raw]
            art["tau_A"][f"{mname}|{m}"] = select_threshold(yva, pv[0], TARGET_RISK, taus)
            art["tau_B"][f"{mname}|{m}"] = select_threshold(yv_all, np.concatenate(pv),
                                                             TARGET_RISK, taus)
    return art


def main():
    cfg = load_config()
    art = fit_artifacts(cfg)
    out = ROOT / cfg["paths"]["models_dir"] / "dexai_artifacts.joblib"
    joblib.dump(art, out)
    print(f"saved: {out}")
    print({k: round(v, 3) for k, v in art["tau_B"].items()})


if __name__ == "__main__":
    main()