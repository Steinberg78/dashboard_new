import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier


def train_ml_model():
    # Exemple de données d'entraînement
    X = [
        [20, 0, 0, 0],  
        [2, 15, 3, 0],  
        [0, 0, 20, 5],   
        [5, 10, 1, 1],   
    ]
    y = [0, 2, 1, 2]
    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X, y)
    joblib.dump(clf, 'ml_reco_model.joblib')


def analyse_scan_ml(stats):
    clf = joblib.load('ml_reco_model.joblib')
    X = np.array([[stats.get('harmless',0), stats.get('undetected',0), stats.get('malicious',0), stats.get('suspicious',0)]])
    pred = clf.predict(X)[0]
    # Interprétation des résultats
    if pred == 0:
        return "Le fichier semble bénin selon l'analyse automatique."
    elif pred == 1:
        return "Attention : le fichier est probablement malveillant. Supprimez-le et analysez votre système."
    elif pred == 2:
        return "Le fichier est suspect. Analyse complémentaire recommandée."
    else:
        return "Analyse automatique : résultat indéterminé."

if __name__ == "__main__":
    train_ml_model()
