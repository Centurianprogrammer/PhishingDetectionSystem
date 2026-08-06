from scipy.io import arff
import pandas as pd

# Load ARFF dataset
data = arff.loadarff('datasets/phishing.arff')

# Convert to DataFrame
df = pd.DataFrame(data[0])

# Show first 5 rows
print(df.head())

# Dataset shape
print("\nDataset Shape:")
print(df.shape)

# Column names
print("\nColumns:")
print(df.columns)