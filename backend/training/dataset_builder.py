import os
import sys
import pandas as pd

# Allow importing from backend/
sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from feature_extractor import extract_features


def build_dataset():
    urls = pd.read_csv("urls.csv")

    rows = []

    for index, row in urls.iterrows():
        url = row["url"]
        label = row["label"]

        print(f"[{index + 1}/{len(urls)}] Processing: {url}")

        try:
            features = extract_features(url)
            features["url"] = url
            features["label"] = label
            rows.append(features)

        except Exception as e:
            print(f"Error processing {url}: {e}")

    dataset = pd.DataFrame(rows)

    dataset.to_csv("training_dataset.csv", index=False)

    print("\nDataset created successfully!")
    print(dataset.head())


if __name__ == "__main__":
    build_dataset()