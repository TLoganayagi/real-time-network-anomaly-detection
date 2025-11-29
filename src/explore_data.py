import pandas as pd
import os
import zipfile

# --- Kaggle API Setup ---
# Note: Ensure your kaggle.json is in C:/Users/<Your-Username>/.kaggle/
try:
    from kaggle.api.kaggle_api_extended import KaggleApi
except (OSError, ImportError):
    print("Kaggle API not found or configured. Please follow setup instructions.")
    exit()

# --- Dataset Information ---
KAGGLE_DATASET = "mrwellsdavid/unsw-nb15"
TRAINING_FILE = "UNSW_NB15_training-set.csv"
DATA_DIR = "data"
FILE_PATH = os.path.join(DATA_DIR, TRAINING_FILE)

def download_and_load_data():
    """
    Downloads the dataset from Kaggle if it doesn't exist,
    then loads it into a pandas DataFrame.
    """
    # Create a data directory if it doesn't exist
    if not os.path.exists(DATA_DIR):
        os.makedirs(DATA_DIR)

    # Download and extract the file if it's not already there
    if not os.path.exists(FILE_PATH):
        print(f"Downloading dataset '{KAGGLE_DATASET}' from Kaggle...")
        try:
            api = KaggleApi()
            api.authenticate()
            # Download the dataset to the data directory
            api.dataset_download_files(KAGGLE_DATASET, path=DATA_DIR, unzip=True)
            print("Download and extraction complete.")
        except Exception as e:
            print(f"Error downloading the data from Kaggle: {e}")
            print("Please ensure your Kaggle API token is set up correctly.")
            return None
    
    # Load the data from the local CSV file
    print(f"Loading data from {FILE_PATH}...")
    try:
        df = pd.read_csv(FILE_PATH)
        print("Data loaded successfully.")
        return df
    except FileNotFoundError:
        print(f"Error: {FILE_PATH} not found after download. Check file name.")
        return None
    except Exception as e:
        print(f"Error loading the data: {e}")
        return None

def main():
    """
    Main function to explore the dataset.
    """
    df = download_and_load_data()

    if df is not None:
        print("\n--- Dataset Head ---")
        print(df.head())

        print("\n--- Dataset Info ---")
        df.info()

        print("\n--- Attack Categories ---")
        if 'attack_cat' in df.columns:
            print(df['attack_cat'].value_counts())
        else:
            print("Column 'attack_cat' not found.")

if __name__ == "__main__":
    main()