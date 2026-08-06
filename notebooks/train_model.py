from scipy.io import arff
import pandas as pd

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

import pickle

# Load dataset
data = arff.loadarff('datasets/phishing.arff')

# Convert to DataFrame
df = pd.DataFrame(data[0])

# Convert byte values to integers
for column in df.columns:
    df[column] = df[column].apply(
        lambda x: int(x.decode('utf-8')) if isinstance(x, bytes) else int(x)
    )

# Features and labels
X = df.drop('Result', axis=1)
y = df['Result']
print("\nDataset Shape:")
print(X.shape)

print("\nFeature Names:")
print(X.columns.tolist())

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# Train Random Forest model
model = RandomForestClassifier()

model.fit(X_train, y_train)

# Predictions
y_pred = model.predict(X_test)

# Accuracy
accuracy = accuracy_score(y_test, y_pred)

print("\nModel Accuracy:")
print(accuracy)

# Detailed report
print("\nClassification Report:")
print(classification_report(y_test, y_pred))

# Save model
with open('models/phishing_model.pkl', 'wb') as file:
    pickle.dump(model, file)

print("\nModel saved successfully!")