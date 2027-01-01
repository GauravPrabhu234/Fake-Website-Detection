import joblib
import pandas as pd
from utils import extract_features

artifact = joblib.load('Malicious_url_classifier.pkl')

model = artifact['model']
label_encoder = artifact['label_encoder']
feature_columns = artifact['feature_columns']

def predict_url(url):
    features = extract_features(url)
    df = pd.DataFrame([features])
    df = df[feature_columns]
    prediction = model.predict(df)
    predicted_class = label_encoder.inverse_transform(prediction)[0]
    return predicted_class

url = "https://www.google.com"

result = predict_url(url)

print("URL:", url)
print("Predicted Category:", result)