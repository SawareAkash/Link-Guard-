import pandas as pd
import pickle
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

print("\n=== TRAINING STARTED ===")

# -------------------------------------------------------
# 1. LOAD DATASET
# -------------------------------------------------------
df = pd.read_csv("PhishingData.csv")

# -------------------------------------------------------
# 2. CLEAN COLUMN NAMES
# -------------------------------------------------------
# Remove extra spaces in column names
df.columns = df.columns.str.strip()

# Drop index column if present
if "index" in df.columns:
    df = df.drop("index", axis=1)

print("Columns used for training:")
print(list(df.columns))

# -------------------------------------------------------
# 3. SPLIT FEATURES & LABEL
# -------------------------------------------------------
X = df.drop("Result", axis=1)
y = df["Result"]   # -1 = Phishing, 1 = Legit

print("Label values:", y.unique())

# -------------------------------------------------------
# 4. TRAIN-TEST SPLIT
# -------------------------------------------------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# -------------------------------------------------------
# 5. TRAIN RANDOM FOREST MODEL
# -------------------------------------------------------
model = RandomForestClassifier(
    n_estimators=300,
    random_state=42,
    class_weight="balanced"
)

model.fit(X_train, y_train)

# -------------------------------------------------------
# 6. EVALUATE MODEL
# -------------------------------------------------------
y_pred = model.predict(X_test)

accuracy = accuracy_score(y_test, y_pred)

print("\n---------------------------")
print("MODEL PERFORMANCE")
print("---------------------------")
print(f"Accuracy: {accuracy:.4f}")

print("\nClassification Report:")
print(classification_report(y_test, y_pred))

# -------------------------------------------------------
# 7. SAVE TRAINED MODEL
# -------------------------------------------------------
with open("model.pkl", "wb") as f:
    pickle.dump(model, f)

print("\n✅ Model trained and saved successfully!")
print("=== TRAINING COMPLETE ===")
