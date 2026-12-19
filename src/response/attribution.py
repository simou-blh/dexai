"""Host attribution for the decisions of detectors v3 and v6, DRY-RUN ONLY.

Groups MALICIOUS decisions by source host, domain and time into incidents, ranks the
hosts and writes the reasons and text recommendations. It never executes, sends or
blocks anything (tests/test_response_guard.py). Rules for a firewall or a resolver are
plain text, marked NOT EXECUTED. The source is a grouping key only, never a model
feature. REVIEW never opens or extends an incident; it is only counted next to it.
"""
import re

import numpy as np
import pandas as pd

BANNER = "DRY-RUN: recommendations only. Nothing is blocked and no command is executed."
NOT_EXECUTED = "NOT EXECUTED - example text for an analyst, to be reviewed before any use"
GAP_H = 6                                        # decisions on one host and domain closer than this are one incident
ALERT, REVIEW = "MALICIOUS", "REVIEW"
WORDS = {"ci_entropy": "mix of characters (entropy)", "ci_digit_ratio": "share of digits", "ci_special_ratio": "share of special characters",
         "ci_unique_char_ratio": "share of different characters", "ci_vowel_ratio": "share of vowels", "ci_max_digit_run": "long runs of digits",
         "max_consonant_run": "long runs of consonants", "alternation": "switching between letters and digits", "bigram_llh": "unusual letter pairs",
         "rare_bigram_share": "share of rare letter pairs", "log_unique": "number of different names", "unique_ratio": "share of names that are new",
         "log_rate": "query rate"}


def votes_to_decision(votes, of=5):
    """v3 has five seeds: most of them must agree for MALICIOUS; a minority is REVIEW."""
    votes = np.asarray(votes)
    return np.where(2 * votes > of, ALERT, np.where(votes > 0, REVIEW, "BENIGN"))


def count(n, what):
    return f"{n:,.0f} {what}{'' if round(n) == 1 else 's'}"


def words(feature):
    return WORDS.get(feature, feature.removeprefix("ci_").replace("_", " "))


def incidents(rows, gap=GAP_H):
    """rows: detector, host, domain, start, end (hours), decision. One dict per incident, with the rows it holds."""
    out = []
    if rows.empty:
        return out
    for (host, domain), g in rows[rows["decision"] != "BENIGN"].groupby(["host", "domain"], sort=True):
        a = g[g["decision"] == ALERT].sort_values("start")
        if a.empty:
            continue
        reach = a["end"].cummax().shift()
        for _, x in a.groupby((a["start"] - reach > gap).cumsum()):
            start, end = float(x["start"].min()), float(x["end"].max())
            near = g[(g["decision"] == REVIEW) & (g["start"] <= end) & (g["end"] >= start)]
            out.append({"host": host, "domain": domain, "start_h": start, "end_h": end, "review_rows": len(near), "rows": x.index.tolist(),
                        "alerts": {k: int(v) for k, v in x["detector"].value_counts().sort_index().items()}})
    return out


def rank_hosts(found):
    """Hosts by number of detectors that agree on one domain, then by number of alerts. The order is a rule, not a probability."""
    if not found:
        return pd.DataFrame(columns=["host", "detectors", "incidents", "domains", "alerts", "first_h"])
    x = pd.DataFrame([{"host": i["host"], "domain": i["domain"], "detectors": len(i["alerts"]), "alerts": sum(i["alerts"].values()), "first_h": i["start_h"]} for i in found])
    h = x.groupby("host").agg(detectors=("detectors", "max"), incidents=("domain", "size"), domains=("domain", "nunique"), alerts=("alerts", "sum"), first_h=("first_h", "min"))
    return h.reset_index().sort_values(["detectors", "alerts", "host"], ascending=[False, False, True]).reset_index(drop=True)


def top_shap(values, n=3):
    """The features that push most toward MALICIOUS."""
    return [(words(f), v) for f, v in sorted(values.items(), key=lambda p: -p[1])[:n] if v > 0]


def reasons(evidence):
    """Sentences for an analyst. evidence: "v3" and/or "v6" -> measured values."""
    out = []
    if "v3" in evidence:
        e = evidence["v3"]
        out.append(f"v3: {count(e['windows'], 'window')} of 60 seconds, about {count(e['median_queries'], 'query').replace('querys', 'queries')} and {count(e['median_names'], 'different name')} each.")
        out.append(f"v3: the names look more like a tunnel than {100 * e['name_percentile']:.1f}% of benign reference windows, the volume more than {100 * e['volume_percentile']:.1f}%. Both must be high.")
        for layer, label in (("name_shap", "name"), ("volume_shap", "volume")):
            top = [f"{w} ({v:+.2f})" for w, v in top_shap(e[layer])]
            if top:
                out.append(f"v3, SHAP of the {label} layer, strongest first: {', '.join(top)}.")
    if "v6" in evidence:
        e = evidence["v6"]
        out.append(f"v6: up to {e['count']:.0f} rarely repeated names in 24 hours (limit of this network: {e['limit']:.0f}).")
        out.append(f"v6: over the limit in up to {e['high_hours']} of the last {e['n']} hours ({e['k']} needed), {count(e['units'], 'alerting hour')}.")
        out.append(f"Context, not used by the rule: about {e['info_bytes']:,.0f} bytes a day if names were made of two words; longer names can carry far more.")
    return out


def recommendations(incident):
    host, domain = incident["host"], incident["domain"]
    if len(incident["alerts"]) > 1:
        which = "Both detectors agree on this host and domain: look at this incident first."
    elif "v6" in incident["alerts"]:
        which = "Only the slow detector alerts: compare with the same domain on other hosts before any decision."
    else:
        which = "Only the fast detector alerts: check whether the activity comes back later."
    return [f"Check the DNS log of {host} from hour {incident['start_h']:.1f} to hour {incident['end_h']:.1f} and confirm the names sent to {domain}.",
            f"Find the program on {host} that asks for {domain}, and ask the user or owner of the machine about it.",
            f"Find out who runs {domain}. Content networks, security products and telemetry also use many new names.", which,
            "If it is confirmed, the responsible person decides about isolating the host or blocking the domain. DEXAI does neither.",
            "Write down the decision and its reason."]


def suggested_rules(host, domain):
    """Rules as text. Names come from untrusted traffic, so anything unusual becomes a placeholder."""
    d = domain if re.fullmatch(r"[a-z0-9_-]+(\.[a-z0-9_-]+)+", domain) else "<domain>"
    h = host if re.fullmatch(r"[0-9A-Fa-f.:]+", host) else f"<address of {re.sub(r'[^A-Za-z0-9 -]', '', host)}>"
    return {"status": NOT_EXECUTED,
            "firewall": f"deny udp and tcp from {h} to any port 53, except to your own resolver",
            "resolver zone (RPZ)": f"{d} CNAME .\n*.{d} CNAME .",
            "rollback": "remove the same lines when the investigation ends"}


def describe(found, rows, evidence):
    """Adds evidence, reasons, recommendations and rules to incidents, most urgent host first. evidence(rows of one incident) -> dict."""
    out = []
    for i in found:
        i = {k: v for k, v in i.items() if k != "rows"} | {"evidence": evidence(rows.loc[i["rows"]])}
        out.append(i | {"reasons": reasons(i["evidence"]), "recommendations": recommendations(i), "suggested_rules": suggested_rules(i["host"], i["domain"])})
    order = {h: k for k, h in enumerate(rank_hosts(found)["host"])}
    return sorted(out, key=lambda i: (order[i["host"]], -len(i["alerts"]), -sum(i["alerts"].values()), i["start_h"]))


def mask(items, keep):
    """Copy of described incidents in which every domain that fails keep(domain) has a neutral label."""
    label = {d: d if keep(d) else f"real domain {i}" for i, d in enumerate(dict.fromkeys(i["domain"] for i in items), 1)}
    items = [{**i, "domain": label[i["domain"]]} for i in items]
    return [i | {"recommendations": recommendations(i), "suggested_rules": suggested_rules(i["host"], i["domain"])} for i in items]
