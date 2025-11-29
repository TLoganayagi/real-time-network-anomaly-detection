import pandas as pd
import os
from sklearn.preprocessing import MinMaxScaler, OneHotEncoder
from sklearn.compose import ColumnTransformer
import joblib

# --- File Paths (Corrected) ---
DATA_DIR = "data"
PROCESSED_DIR = "processed"
# CORRECTED FILENAME: Use underscore instead of hyphen
INPUT_FILE = os.path.join(DATA_DIR, "UNSW_NB15_training-set.csv")
OUTPUT_FILE = os.path.join(PROCESSED_DIR, "processed_training_data.csv")
PREPROCESSOR_FILE = os.path.join(PROCESSED_DIR, "preprocessor.joblib")

def preprocess_data():
    """
    Loads the raw data, cleans it, preprocesses it, and saves the result.
    """
    # Create processed data directory if it doesn't exist
    if not os.path.exists(PROCESSED_DIR):
        os.makedirs(PROCESSED_DIR)

    print("Loading raw data...")
    try:
        df = pd.read_csv(INPUT_FILE)
    except FileNotFoundError:
        print(f"Error: Raw data file not found at {INPUT_FILE}")
        print("Please ensure you have run 'src/explore_data.py' successfully first.")
        return

    # --- 1. Feature Selection and Cleaning ---
    # Drop the ID and label columns
    df = df.drop(['id', 'label'], axis=1)
    
    # The 'service' column has '-' which is equivalent to 'None'. Let's keep it consistent.
    df['service'] = df['service'].replace('-', 'none')

    # --- 2. Separate Normal Data for Training ---
    # We will train our unsupervised model only on "Normal" data.
    normal_df = df[df['attack_cat'] == 'Normal'].copy()
    normal_df = normal_df.drop('attack_cat', axis=1) # Drop the category column now
    print(f"Isolated {len(normal_df)} 'Normal' records for training.")

    # --- 3. Identify Categorical and Numerical Features ---
    categorical_features = normal_df.select_dtypes(include=['object']).columns
    numerical_features = normal_df.select_dtypes(include=['number']).columns

    print(f"\nCategorical features: {list(categorical_features)}")
    print(f"Numerical features: {len(numerical_features)} columns")

    # --- 4. Create the Preprocessing Pipeline ---
    # This object will handle both encoding and scaling
    preprocessor = ColumnTransformer(
        transformers=[
            ('num', MinMaxScaler(), numerical_features),
            ('cat', OneHotEncoder(handle_unknown='ignore', sparse_output=False), categorical_features)
        ],
        remainder='passthrough' # Keep other columns if any (shouldn't be any)
    )

    # --- 5. Fit and Transform the Data ---
    print("\nFitting preprocessor and transforming data...")
    processed_data = preprocessor.fit_transform(normal_df)

    # --- 6. Save the Processed Data and Preprocessor ---
    # Get the new column names after one-hot encoding
    new_cat_features = preprocessor.named_transformers_['cat'].get_feature_names_out(categorical_features)
    new_columns = list(numerical_features) + list(new_cat_features)
    
    # Convert the processed data back to a DataFrame
    processed_df = pd.DataFrame(processed_data, columns=new_columns, index=normal_df.index)
    
    print(f"Saving processed data to {OUTPUT_FILE}...")
    processed_df.to_csv(OUTPUT_FILE, index=False)
    
    print(f"Saving the preprocessor object to {PREPROCESSOR_FILE}...")
    joblib.dump(preprocessor, PREPROCESSOR_FILE)

    print("\nPreprocessing complete.")
    print("--- Processed Data Head ---")
    print(processed_df.head())

if __name__ == "__main__":
    preprocess_data()