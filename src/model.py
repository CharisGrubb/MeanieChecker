import joblib, os
import numpy as np
import pandas as pd
from typing import Dict, Any
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report
)
from sklearn.model_selection import train_test_split


class MalwareDetectorModel:
    """Handles training, evaluation, persistence, and inference for PE malware detection."""

    def __init__(self, model_path: str = "models/malware_detector.joblib"):
        self.model_path = model_path
        self.model = None
        self.feature_names = []

    def train(self, df: pd.DataFrame, label_column: str = "label", 
        test_size: float = 0.25, random_state: int = 42) -> Dict[str, Any]:
        """
        Trains a Random Forest classifier on tabular PE features.
        
        Args:
            df: DataFrame containing features and binary label (0 = benign, 1 = malware).
            label_column: Column name containing the binary classification targets.
            test_size: Ratio of test split.
            random_state: Seed for reproducibility.

        Returns:
            Dictionary containing evaluation metrics on the test set.
        """
        # Separate features and targets
        x = df.drop(columns=[label_column, "file_path", "filename"], errors="ignore")
        y = df[label_column]

        # Store expected feature order for inference
        self.feature_names = x.columns.tolist()

        # Split data
        X_train, X_test, y_train, y_test = train_test_split( x, y, test_size=test_size, random_state=random_state
                                                            , stratify=y)

        # Initialize Random Forest
        # class_weight='balanced' handles imbalanced datasets (e.g., more benign than malware)
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=-1  # Use all CPU cores
        )

        # Train model
        self.model.fit(X_train, y_train)

        # Evaluate performance
        y_pred = self.model.predict(X_test)
        y_proba = self.model.predict_proba(X_test)[:, 1]

        # Calculate metrics critical for security
        tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
        
        metrics = {
            "accuracy": round(accuracy_score(y_test, y_pred), 4),
            "precision": round(precision_score(y_test, y_pred), 4),
            "recall": round(recall_score(y_test, y_pred), 4),
            "f1_score": round(f1_score(y_test, y_pred), 4),
            "roc_auc": round(roc_auc_score(y_test, y_proba), 4),
            "false_positive_rate": round(fp / (fp + tn), 4), # Critical: High FPR destroys user trust
            "confusion_matrix": {"TP": int(tp), "FP": int(fp), "TN": int(tn), "FN": int(fn)}
        }

        return metrics

    def predict(self, feature_dict: Dict[str, Any]) -> Dict[str, Any]:
        """
        Runs inference on a single feature dictionary produced by PEFeatureExtractor.
        Handles missing keys by aligning with trained feature names.
        """
        if self.model is None:
            raise ValueError("Model is not loaded or trained. Call load() or train() first.")

        # Handle errors during feature extraction (e.g., malformed PEs)
        if feature_dict.get("error_malformed_pe") == 1:
            return {
                "prediction": "Suspicious / Corrupted",
                "risk_score": 0.85,
                "is_malware": True,
                "reason": "Malformed or non-standard PE structure."
            }

        # Align input dictionary to training feature order (fill missing features with 0)
        input_vector = [feature_dict.get(col, 0) for col in self.feature_names]
        input_array = np.array([input_vector])

        # Generate prediction & risk score (probability of class 1)
        probability = self.model.predict_proba(input_array)[0][1]
        is_malware = probability >= 0.5

        return {
            "is_malware": bool(is_malware),
            "risk_score": round(float(probability), 4),
            "label": "Malicious" if is_malware else "Benign"
        }

    def save(self, target_path: str = None) -> str:
        """Serializes the model and feature names to disk."""
        save_path = target_path or self.model_path
        os.makedirs(os.path.dirname(save_path), exist_ok=True)
        
        payload = {
            "model": self.model,
            "feature_names": self.feature_names
        }
        joblib.dump(payload, save_path)
        return save_path

    def load(self, source_path: str = None) -> None:
        """Loads a pre-trained model artifact from disk."""
        load_path = source_path or self.model_path
        if not os.path.exists(load_path):
            raise FileNotFoundError(f"No model found at {load_path}")

        payload = joblib.load(load_path)
        self.model = payload["model"]
        self.feature_names = payload["feature_names"]


# Local Testing usage (or short demonstration)
if __name__ == "__main__":
    # 1. Create dummy training dataset for demonstration
    dummy_data = {
        "file_size": [10240, 512000, 20480, 819200, 15000],
        "entropy_max": [4.2, 7.8, 5.1, 7.6, 4.8],
        "suspicious_import_count": [0, 5, 1, 6, 0],
        "num_sections": [3, 6, 4, 7, 3],
        "label": [0, 1, 0, 1, 0]  # 0 = Benign, 1 = Malware
    }
    df = pd.DataFrame(dummy_data)

    # 2. Train and save model
    detector = MalwareDetectorModel()
    metrics = detector.train(df)
    print("Training Metrics:", metrics)
    
    saved_file = detector.save()
    print(f"Model saved to {saved_file}")

    # 3. Simulate inference on a new sample
    test_extractor_output = {
        "file_size": 450000,
        "entropy_max": 7.5,
        "suspicious_import_count": 4,
        "num_sections": 5
    }
    
    result = detector.predict(test_extractor_output)
    print("\nSample Prediction Result:", result)
