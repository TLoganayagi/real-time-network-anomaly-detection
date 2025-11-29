import pandas as pd
import os
from sklearn.ensemble import IsolationForest
import joblib

# --- File Paths ---
PROCESSED_DIR = "processed"
MODELS_DIR = "models"
INPUT_FILE = os.path.join(PROCESSED_DIR, "processed_training_data.csv")
MODEL_FILE = os.path.join(MODELS_DIR, "anomaly_model.joblib")

def train_model():
    """
    Loads the preprocessed data and trains an Isolation Forest model.
    """
    # Create models directory if it doesn't exist
    if not os.path.exists(MODELS_DIR):
        os.makedirs(MODELS_DIR)

    print("Loading preprocessed data...")
    try:
        df = pd.read_csv(INPUT_FILE)
    except FileNotFoundError:
        print(f"Error: Processed data file not found at {INPUT_FILE}")
        print("Please ensure you have run 'src/preprocess_data.py' successfully first.")
        return

    print("Training Isolation Forest model...")
    # Initialize the model.
    # 'contamination' is the expected proportion of anomalies in the data.
    # Since we trained on 'Normal' data, we expect anomalies in new data.
    # 'auto' is a good starting point.
    # n_jobs=-1 uses all available CPU cores to speed up training.
    model = IsolationForest(contamination='auto', random_state=42, n_jobs=-1)

    # Train the model
    model.fit(df)

    print(f"Saving the trained model to {MODEL_FILE}...")
    joblib.dump(model, MODEL_FILE)

    print("\nModel training complete.")
    print(f"Model saved successfully at: {MODEL_FILE}")

if __name__ == "__main__":
    train_model()