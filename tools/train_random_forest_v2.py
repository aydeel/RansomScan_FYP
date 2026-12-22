"""
train_random_forest_v2.py - train a MULTI-CLASS Random Forest on dataset_multiclass.csv
(BENIGN / MALICIOUS / BRUTEFORCE / FLOOD), using 5 features including the new connection-rate.
Mirrors your original train_random_forest.py, extended for multiple classes.
Saves to model_v2.pkl - your original model.pkl is untouched. Once you're happy with the metrics,
copy model_v2.pkl over model.pkl yourself (keep a backup of the old one first).
"""
import os
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report
import joblib

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # repository root
CSV_FILE = os.path.join(BASE_DIR, "data", "dataset_multiclass.csv")
MODEL_FILE = os.path.join(BASE_DIR, "model_v2.pkl")
FEATURES = ["packet_count", "flow_duration", "h_packet_size", "h_iat", "conn_rate"]

print(f"\n📂 Loading: {CSV_FILE}")
df = pd.read_csv(CSV_FILE)
print(f"✅ Loaded {len(df)} rows")
print(f"\n📊 Class distribution:\n{df['label'].value_counts()}")

X = df[FEATURES].values
y = df["label"].values   # kept as strings - sklearn trains and predicts directly on them, no LabelEncoder needed
classes = sorted(set(y))

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42, stratify=y)
print(f"\n🔀 Split: {len(X_train)} train / {len(X_test)} test")

print(f"\n🌲 Training Random Forest (n_estimators=100, max_depth=15)...")
model = RandomForestClassifier(n_estimators=100, max_depth=15, random_state=42, n_jobs=-1, class_weight="balanced")
model.fit(X_train, y_train)
print(f"✅ Model trained. Classes: {list(model.classes_)}")

y_pred = model.predict(X_test)

print("\n" + "=" * 60)
print("  📊 EVALUATION RESULTS (multi-class)")
print("=" * 60)
print(f"  Overall accuracy : {accuracy_score(y_test, y_pred) * 100:.2f} %")
print("\n  Confusion Matrix  (rows = actual, columns = predicted)")
print(f"  classes: {classes}")
print(confusion_matrix(y_test, y_pred, labels=classes))
print("\n  Classification Report (per class, plus macro/weighted average):")
print(classification_report(y_test, y_pred, labels=classes, zero_division=0))

print("  Feature Importance:")
for feat, imp in sorted(zip(FEATURES, model.feature_importances_), key=lambda x: -x[1]):
    print(f"    {feat:<20} {imp:.4f}")

print("\n" + "=" * 60)
print("  🔁 5-Fold Cross-Validation (accuracy)")
print("=" * 60)
cv_scores = cross_val_score(model, X, y, cv=5, scoring="accuracy")
print(f"  CV scores : {[round(s, 4) for s in cv_scores]}")
print(f"  CV mean   : {cv_scores.mean():.4f}   CV std : {cv_scores.std():.4f}")

joblib.dump(model, MODEL_FILE)
print(f"\n✅ Model saved to: {MODEL_FILE}  (copy over model.pkl yourself once you're satisfied)")
