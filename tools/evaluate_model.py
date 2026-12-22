"""
evaluate_model.py - honest evaluation of the multi-class Random Forest (21 Dec 2026)

Two evaluations on dataset_multiclass.csv:
  1. RANDOM split  (stratified 70/30) - the optimistic number. Flows from the same capture session
     land in both train and test, so the model is partly tested on near-copies of what it trained on.
  2. GROUPED split (leave-session-out, GroupKFold on the 'source' column) - the honest number.
     Every flow from one session is in test OR train, never both, so this measures whether the model
     generalises to an attack session it has never seen. This is the number to report in Chapter 4.

Prints per-class precision/recall/F1 and a confusion matrix for each, so the gap between them is visible.
Does NOT save a model - that's train_random_forest_v2.py's job. Run that for the deployed model.
"""
import os
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, GroupKFold
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # repository root
CSV = os.path.join(BASE_DIR, "data", "dataset_multiclass.csv")
FEATURES = ["packet_count", "flow_duration", "h_packet_size", "h_iat", "conn_rate"]
CLASSES = ["BENIGN", "BRUTEFORCE", "FLOOD", "MALICIOUS"]
RF = dict(n_estimators=100, max_depth=15, random_state=42, n_jobs=-1, class_weight="balanced")


def show(y_true, y_pred, title):
    print(f"\n{'='*64}\n  {title}\n{'='*64}")
    print(f"  Accuracy: {accuracy_score(y_true, y_pred)*100:.2f}%")
    print("\n  Confusion matrix (rows=actual, cols=predicted):")
    cm = confusion_matrix(y_true, y_pred, labels=CLASSES)
    print("            " + "".join(f"{c[:5]:>8}" for c in CLASSES))
    for c, row in zip(CLASSES, cm):
        print(f"  {c:<10}" + "".join(f"{v:>8}" for v in row))
    print("\n" + classification_report(y_true, y_pred, labels=CLASSES, zero_division=0))


def main():
    df = pd.read_csv(CSV)
    if "source" not in df.columns:
        raise SystemExit("dataset has no 'source' column - rebuild it with append_to_dataset_v3.py")
    X, y, g = df[FEATURES].values, df["label"].values, df["source"].values
    print(f"Loaded {len(df):,} rows, {df['source'].nunique()} sources")
    print(df["label"].value_counts().to_string())

    # 1. optimistic random split
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)
    m = RandomForestClassifier(**RF).fit(Xtr, ytr)
    show(yte, m.predict(Xte), "1. RANDOM 70/30 split (optimistic - flows leak between train/test)")

    # 2. honest: leave ONE lab session out, CIC benchmark always in training (deployment-realistic)
    lab = sorted(u for u in df["source"].unique() if u.startswith("lab:"))
    yte_all, yp_all, idx_all = [], [], []
    for held in lab:
        te = g == held
        if df.loc[te, "label"].nunique() == 1 and df.loc[te, "label"].iloc[0] == "BENIGN":
            continue                                   # benign-only session: nothing to score for recall
        tr = ~te
        if not set(y[tr]) >= set(CLASSES): continue
        m = RandomForestClassifier(**RF).fit(X[tr], y[tr])
        yte_all.append(y[te]); yp_all.append(m.predict(X[te])); idx_all.append(np.where(te)[0])
    yt, yp = np.concatenate(yte_all), np.concatenate(yp_all)
    show(yt, yp, "2. LEAVE-ONE-LAB-SESSION-OUT, CIC always in training (honest, report THIS)")

    print(f"\n{'='*64}\n  Per-session detection (held-out session never seen in training)\n{'='*64}")
    res = pd.DataFrame({"source": g[np.concatenate(idx_all)], "true": yt, "pred": yp})
    for src, grp in res.groupby("source"):
        atk = grp[grp.true != "BENIGN"]
        ben = grp[grp.true == "BENIGN"]
        line = f"  {src:<26}"
        if len(atk): line += f" {atk.true.iloc[0]:<11} recall {(atk.pred==atk.true).mean()*100:5.1f}% ({len(atk)} atk)"
        if len(ben): line += f"   benign FP {(ben.pred!='BENIGN').mean()*100:4.1f}% ({len(ben)} ben)"
        print(line)

    # 3. how the two CIC benchmarks do when a model is trained only on lab data (cross-source stress)
    print(f"\n{'='*64}\n  3. CIC benchmark tested on a LAB-ONLY model (cross-source stress)\n{'='*64}")
    labmask = np.array([u.startswith("lab:") for u in g])
    m = RandomForestClassifier(**RF).fit(X[labmask], y[labmask])
    for src in ("cic:cic_bruteforce.csv", "cic:cic_ddos.csv"):
        te = g == src; atk = y[te] != "BENIGN"
        pr = m.predict(X[te]); rec = (pr[atk] == y[te][atk]).mean()
        print(f"  {src:<26} {y[te][atk][0]:<11} recall {rec*100:5.1f}%  (lab-trained model on public data)")

if __name__ == "__main__":
    main()
