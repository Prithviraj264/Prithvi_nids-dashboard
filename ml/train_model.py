"""
Train the NIDS classifier on NSL-KDD.

Pipeline:
    1. Load KDDTrain+.txt / KDDTest+.txt (no header, 43 columns)
    2. Drop the 'difficulty' column (not a feature)
    3. Map raw attack labels -> 6 project categories
    4. One-hot encode categorical features (protocol_type, service, flag)
    5. Align train/test columns (test set may be missing some service values)
    6. Scale numeric features with StandardScaler
    7. Encode the 6 target categories with LabelEncoder
    8. Train a RandomForestClassifier
    9. Evaluate on the held-out test set, print accuracy + per-class report
    10. Save model, scaler, label encoder, and final feature column order

Run with:
    python ml/train_model.py
"""

import os
import sys
import time

import joblib
import numpy as np
import pandas as pd
from imblearn.over_sampling import SMOTE
from xgboost import XGBClassifier
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from sklearn.ensemble import RandomForestClassifier, VotingClassifier

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import Config
from ml.nsl_kdd_reference import COLUMN_NAMES, CATEGORICAL_COLUMNS, map_label_to_category

TRAIN_PATH = os.path.join(Config.DATASET_DIR, "KDDTrain+.txt")
TEST_PATH = os.path.join(Config.DATASET_DIR, "KDDTest+.txt")


def load_dataset(path):
    if not os.path.exists(path):
        raise FileNotFoundError(
            f"Could not find {path}. Make sure KDDTrain+.txt / KDDTest+.txt "
            f"are placed in the dataset/ folder."
        )
    df = pd.read_csv(path, names=COLUMN_NAMES, header=None)
    df = df.drop(columns=["difficulty"])
    df["category"] = df["label"].apply(map_label_to_category)
    df = df.drop(columns=["label"])
    
    # Feature Engineering
    df["byte_ratio"] = np.where(df["dst_bytes"] > 0, df["src_bytes"] / df["dst_bytes"], df["src_bytes"].astype(float)).round(3)
    df["byte_rate"] = np.where(df["duration"] > 0, (df["src_bytes"] + df["dst_bytes"]) / df["duration"], (df["src_bytes"] + df["dst_bytes"]).astype(float)).round(3)
    
    return df


def preprocess(train_df, test_df):
    # One-hot encode categorical columns
    train_encoded = pd.get_dummies(train_df, columns=CATEGORICAL_COLUMNS)
    test_encoded = pd.get_dummies(test_df, columns=CATEGORICAL_COLUMNS)

    # Align columns: test set may lack some rare service/flag values seen in train
    train_features = train_encoded.drop(columns=["category"])
    test_features = test_encoded.drop(columns=["category"])

    train_features, test_features = train_features.align(
        test_features, join="left", axis=1, fill_value=0
    )

    feature_columns = list(train_features.columns)

    X_train = train_features[feature_columns].astype(float)
    X_test = test_features[feature_columns].astype(float)
    y_train_raw = train_encoded["category"]
    y_test_raw = test_encoded["category"]

    return X_train, X_test, y_train_raw, y_test_raw, feature_columns


def main():
    print("=" * 60)
    print("NIDS MODEL TRAINING")
    print("=" * 60)

    print("\n[1/7] Loading datasets...")
    train_df = load_dataset(TRAIN_PATH)
    test_df = load_dataset(TEST_PATH)
    print(f"  Train rows: {len(train_df)}  |  Test rows: {len(test_df)}")
    print("  Category distribution (train):")
    print(train_df["category"].value_counts().to_string())

    print("\n[2/7] Encoding categorical features + aligning columns...")
    X_train, X_test, y_train_raw, y_test_raw, feature_columns = preprocess(train_df, test_df)
    print(f"  Total feature columns after encoding: {len(feature_columns)}")

    print("\n[3/7] Scaling numeric features...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    print("\n[4/7] Encoding target labels...")
    label_encoder = LabelEncoder()
    y_train = label_encoder.fit_transform(y_train_raw)
    y_test = label_encoder.transform(y_test_raw)
    print(f"  Classes: {list(label_encoder.classes_)}")

    print("\n[5/7] Oversampling rare classes with SMOTE...")
    before_counts = pd.Series(y_train).value_counts().sort_index()
    # k_neighbors must be smaller than the smallest class size; Bot has very
    # few samples (~52) so we cap it conservatively to avoid SMOTE errors.
    smallest_class_size = before_counts.min()
    k_neighbors = max(1, min(5, smallest_class_size - 1))
    smote = SMOTE(random_state=42, k_neighbors=k_neighbors)
    X_train_scaled, y_train = smote.fit_resample(X_train_scaled, y_train)
    after_counts = pd.Series(y_train).value_counts().sort_index()
    print("  Before:", before_counts.to_dict())
    print("  After :", after_counts.to_dict())

    print("\n[6/7] Training XGBoostClassifier...")
    start = time.time()
    xgb_model = XGBClassifier(
        n_estimators=218,
        max_depth=9,
        learning_rate=0.283,
        subsample=0.782,
        colsample_bytree=0.721,
        gamma=0.225,
        min_child_weight=3,
        max_delta_step=5,
        n_jobs=-1,
        random_state=42,
        eval_metric="mlogloss",
    )
    
    rf_model = RandomForestClassifier(
        n_estimators=200, 
        max_depth=15, 
        class_weight="balanced", 
        n_jobs=-1, 
        random_state=42
    )

    model = VotingClassifier(
        estimators=[('xgb', xgb_model), ('rf', rf_model)],
        voting='soft'
    )
    model.fit(X_train_scaled, y_train)
    print(f"  Training took {time.time() - start:.2f}s")

    print("\n[7/7] Evaluating on test set...")
    y_pred = model.predict(X_test_scaled)
    acc = accuracy_score(y_test, y_pred)
    print(f"  Test Accuracy: {acc * 100:.2f}%\n")
    print(classification_report(y_test, y_pred, target_names=label_encoder.classes_))
    print("Confusion matrix:")
    print(confusion_matrix(y_test, y_pred))

    # --- Save artifacts ---
    os.makedirs(os.path.dirname(Config.MODEL_PATH), exist_ok=True)
    joblib.dump(model, Config.MODEL_PATH)
    joblib.dump(scaler, Config.SCALER_PATH)
    joblib.dump(label_encoder, Config.ENCODER_PATH)
    joblib.dump(feature_columns, Config.FEATURE_COLUMNS_PATH)

    print("\nSaved artifacts:")
    print(f"  Model:            {Config.MODEL_PATH}")
    print(f"  Scaler:           {Config.SCALER_PATH}")
    print(f"  Label encoder:    {Config.ENCODER_PATH}")
    print(f"  Feature columns:  {Config.FEATURE_COLUMNS_PATH}")
    print("\nDone.")


if __name__ == "__main__":
    main()
