import os
import sys
import time
import optuna
import pandas as pd
import numpy as np
from imblearn.over_sampling import SMOTE
from xgboost import XGBClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import Config
from ml.nsl_kdd_reference import COLUMN_NAMES, CATEGORICAL_COLUMNS, map_label_to_category

TRAIN_PATH = os.path.join(Config.DATASET_DIR, "KDDTrain+.txt")

def load_and_preprocess():
    print("Loading data...")
    df = pd.read_csv(TRAIN_PATH, names=COLUMN_NAMES, header=None)
    df = df.drop(columns=["difficulty"])
    df["category"] = df["label"].apply(map_label_to_category)
    df = df.drop(columns=["label"])
    
    # Same engineered features as train_model.py
    df["byte_ratio"] = np.where(df["dst_bytes"] > 0, df["src_bytes"] / df["dst_bytes"], df["src_bytes"].astype(float)).round(3)
    df["byte_rate"] = np.where(df["duration"] > 0, (df["src_bytes"] + df["dst_bytes"]) / df["duration"], (df["src_bytes"] + df["dst_bytes"]).astype(float)).round(3)

    # Encode categorical columns
    df_encoded = pd.get_dummies(df, columns=CATEGORICAL_COLUMNS)
    y_raw = df_encoded["category"]
    X_raw = df_encoded.drop(columns=["category"]).astype(float)
    
    # Subsample for faster Optuna tuning (e.g. 30% of data)
    X_tune, _, y_tune, _ = train_test_split(X_raw, y_raw, train_size=0.3, random_state=42, stratify=y_raw)
    
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_tune)
    
    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(y_tune)
    
    print("Applying SMOTE...")
    before_counts = pd.Series(y_encoded).value_counts()
    smallest = before_counts.min()
    smote = SMOTE(random_state=42, k_neighbors=max(1, min(5, smallest - 1)))
    X_resampled, y_resampled = smote.fit_resample(X_scaled, y_encoded)
    
    # Split tuning data into train and validation
    return train_test_split(X_resampled, y_resampled, test_size=0.2, random_state=42, stratify=y_resampled)

# Load globally once for all Optuna trials
X_train, X_val, y_train, y_val = load_and_preprocess()

def objective(trial):
    params = {
        "n_estimators": trial.suggest_int("n_estimators", 100, 300),
        "max_depth": trial.suggest_int("max_depth", 4, 12),
        "learning_rate": trial.suggest_float("learning_rate", 0.01, 0.3, log=True),
        "subsample": trial.suggest_float("subsample", 0.6, 1.0),
        "colsample_bytree": trial.suggest_float("colsample_bytree", 0.6, 1.0),
        "gamma": trial.suggest_float("gamma", 0.0, 5.0),
        "min_child_weight": trial.suggest_int("min_child_weight", 1, 10),
        # max_delta_step helps with conservative predictions in overlapping/imbalanced datasets
        "max_delta_step": trial.suggest_int("max_delta_step", 0, 10),
    }
    
    model = XGBClassifier(
        **params,
        n_jobs=-1,
        random_state=42,
        eval_metric="mlogloss",
    )
    
    model.fit(X_train, y_train)
    y_pred = model.predict(X_val)
    
    # We maximize macro F1 score so the model is forced to care about ALL classes (especially Bot & BruteForce)
    macro_f1 = f1_score(y_val, y_pred, average="macro")
    return macro_f1

if __name__ == "__main__":
    print("Starting Optuna Tuning... Targeting MACRO F1-Score.")
    study = optuna.create_study(direction="maximize")
    # Run 15 trials to keep it quick for the mentor session
    study.optimize(objective, n_trials=15)
    
    print("\nBest trial:")
    trial = study.best_trial
    print(f"  Macro F1 Value: {trial.value:.4f}")
    print("  Params: ")
    for key, value in trial.params.items():
        print(f"    {key}: {value}")
