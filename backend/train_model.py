"""
train_model.py
Trains an Ensemble (VotingClassifier) on combined datasets.
Run:  python train_model.py
"""
import pandas as pd
import pickle
import os
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier, ExtraTreesClassifier, VotingClassifier
from sklearn.metrics import classification_report, accuracy_score

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

FEATURE_COLS = [
    'having_IPhaving_IP_Address ',
    'URLURL_Length ',
    'Shortining_Service ',
    'having_At_Symbol ',
    'double_slash_redirecting ',
    'Prefix_Suffix ',
    'having_Sub_Domain ',
    'HTTPS_token ',
    'port ',
    'suspicious_keywords',
    'excessive_dots',
    'long_subdomain',
]

frames = []

uci_path = os.path.join(BASE_DIR, "phishing_dataset.csv")
if os.path.exists(uci_path):
    print("Loading UCI dataset...")
    df_uci = pd.read_csv(uci_path)
    for col in ['suspicious_keywords', 'excessive_dots', 'long_subdomain']:
        df_uci[col] = 0
    df_uci['label'] = df_uci['Result'].replace(-1, 0)
    df_uci = df_uci[FEATURE_COLS + ['label']]
    frames.append(df_uci)
    print(f"  UCI: {len(df_uci)} samples")

raw_path = os.path.join(BASE_DIR, "raw_urls_dataset.csv")
if os.path.exists(raw_path):
    print("Loading raw_urls_dataset...")
    df_raw = pd.read_csv(raw_path)
    for col in FEATURE_COLS:
        if col not in df_raw.columns:
            df_raw[col] = 0
    df_raw = df_raw[FEATURE_COLS + ['label']]
    frames.append(df_raw)
    print(f"  Raw URLs: {len(df_raw)} samples")

if not frames:
    print("ERROR: No dataset found."); raise SystemExit(1)

data = pd.concat(frames, ignore_index=True).dropna()
print(f"\nCombined: {len(data)} samples")
print(f"Classes: {data['label'].value_counts().to_dict()}")

X = data[FEATURE_COLS]
y = data['label'].astype(int)

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

print("\nTraining Ensemble (RF + GB + ET)...")
rf = RandomForestClassifier(n_estimators=300, random_state=42, n_jobs=-1, class_weight='balanced')
gb = GradientBoostingClassifier(n_estimators=200, max_depth=5, random_state=42)
et = ExtraTreesClassifier(n_estimators=300, random_state=42, n_jobs=-1, class_weight='balanced')

model = VotingClassifier(estimators=[('rf',rf),('gb',gb),('et',et)], voting='soft')
model.fit(X_train, y_train)

y_pred = model.predict(X_test)
acc = accuracy_score(y_test, y_pred)
print(f"\nAccuracy: {acc:.4f} ({acc*100:.1f}%)")
print("\nClassification Report:")
print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))

os.makedirs(os.path.join(BASE_DIR, "model"), exist_ok=True)
model_path = os.path.join(BASE_DIR, "model", "phishing_model.pkl")
with open(model_path, "wb") as f:
    pickle.dump(model, f)

print(f"\nModel saved to {model_path}")
print(f"Training complete! Accuracy: {acc*100:.1f}%")