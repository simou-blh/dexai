"""SHAP explanations for the DEXAI detectors (global and local).

- Tree models (Random Forest, XGBoost): shap.TreeExplainer, positive class.
  XGBoost values are log-odds; Random Forest values are probability units.
- Logistic Regression: closed-form linear SHAP with the training mean as the
  background: coef_i * (x_i - mean_i) / scale_i (log-odds units).
SHAP values explain model behaviour; they are not evidence of causation.
"""
import numpy as np
import shap


def _xgb_native(model, X):
    import xgboost as xgb
    contrib = model.get_booster().predict(xgb.DMatrix(X), pred_contribs=True)
    return contrib[:, :-1]


def shap_values_positive(model, X, kind):
    """SHAP values (n_samples, n_features) for the positive (exfiltration) class."""
    X = np.asarray(X, dtype=float)
    if kind == "logreg":
        scaler, lr = model.steps[0][1], model.steps[-1][1]
        return lr.coef_[0] * (X - scaler.mean_) / scaler.scale_
    try:
        sv = shap.TreeExplainer(model).shap_values(X, check_additivity=False)
        if isinstance(sv, list):
            sv = sv[1]
        sv = np.asarray(sv)
        if sv.ndim == 3:
            sv = sv[:, :, 1]
        return sv
    except Exception:
        if kind != "xgboost":
            raise
        return _xgb_native(model, X)


def importance_share(sv):
    """Mean |SHAP| per feature, normalised to sum to 1."""
    m = np.abs(sv).mean(axis=0)
    s = m.sum()
    return m / s if s > 0 else m