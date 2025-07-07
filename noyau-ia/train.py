#!/usr/bin/env python3
"""
Bastion Zero - Script de Fine-tuning IA
Utilise les données collectées pour affiner le modèle de détection de menaces
"""

import os
import sys
import logging
import pandas as pd
import numpy as np
import torch
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from transformers import (
    AutoTokenizer,
    AutoModelForSequenceClassification,
    Trainer,
    TrainingArguments,
    pipeline,
    EarlyStoppingCallback
)
from torch.utils.data import Dataset, DataLoader
import json
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional

# Configuration du logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('training.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger(__name__)

# Import de notre module de base de données
try:
    from database import SessionLocal, ThreatReportDB, init_database
except ImportError:
    logger.error("Impossible d'importer le module database. Vérifiez que database.py existe.")
    sys.exit(1)

class PhishingDataset(Dataset):
    """Dataset personnalisé pour l'entraînement du modèle de détection de phishing"""
    
    def __init__(self, encodings: Dict[str, List], labels: List[int]):
        self.encodings = encodings
        self.labels = labels

    def __getitem__(self, idx: int) -> Dict[str, torch.Tensor]:
        item = {key: torch.tensor(val[idx]) for key, val in self.encodings.items()}
        item['labels'] = torch.tensor(self.labels[idx])
        return item

    def __len__(self) -> int:
        return len(self.labels)

class ThreatDataProcessor:
    """Classe pour traiter et préparer les données de menaces"""
    
    def __init__(self):
        self.model_name = "distilbert-base-uncased"
        self.tokenizer = AutoTokenizer.from_pretrained(self.model_name)
        
    def load_data_from_database(self, min_reports: int = 50) -> pd.DataFrame:
        """Charge les données de menaces depuis la base de données"""
        logger.info("Chargement des données depuis la base de données...")
        
        try:
            db = SessionLocal()
            reports = db.query(ThreatReportDB).all()
            db.close()
            
            if len(reports) < min_reports:
                logger.warning(f"Seulement {len(reports)} rapports trouvés. Minimum requis: {min_reports}")
                return pd.DataFrame()
            
            # Conversion en DataFrame
            data = []
            for report in reports:
                # Extraction des informations pertinentes
                text_features = self._extract_text_features(report)
                
                # Détermination du label (0 = sûr, 1 = malveillant)
                if report.report_type == 'false_positive_report':
                    label = 0  # Contestation = site sûr
                else:
                    label = 1  # Signalement = site malveillant
                
                data.append({
                    'text': text_features,
                    'label': label,
                    'url': report.url,
                    'report_type': report.report_type,
                    'confidence': report.confidence,
                    'timestamp': report.reported_at
                })
            
            df = pd.DataFrame(data)
            logger.info(f"Données chargées: {len(df)} échantillons")
            logger.info(f"Répartition des labels: {df['label'].value_counts().to_dict()}")
            
            return df
            
        except Exception as e:
            logger.error(f"Erreur lors du chargement des données: {e}")
            return pd.DataFrame()
    
    def _extract_text_features(self, report: ThreatReportDB) -> str:
        """Extrait et combine les caractéristiques textuelles d'un rapport"""
        features = []
        
        # URL principale
        features.append(report.url)
        
        # Informations du contexte si disponibles
        if report.evidence_data:
            evidence = report.evidence_data
            if isinstance(evidence, dict):
                # Description si disponible
                if 'description' in evidence:
                    features.append(evidence['description'])
                
                # Méthode de détection
                if 'detection_method' in evidence:
                    features.append(evidence['detection_method'])
                
                # Évidence supplémentaire
                if 'additional_evidence' in evidence:
                    additional = evidence['additional_evidence']
                    if isinstance(additional, dict):
                        for key, value in additional.items():
                            if isinstance(value, str):
                                features.append(f"{key}: {value}")
        
        # Combinaison de toutes les caractéristiques
        combined_text = " ".join(features)
        return combined_text
    
    def prepare_training_data(self, df: pd.DataFrame, test_size: float = 0.2) -> tuple:
        """Prépare les données pour l'entraînement"""
        if df.empty:
            return None, None, None, None
        
        # Nettoyage des données
        df = df.dropna(subset=['text', 'label'])
        df = df[df['text'].str.len() > 10]  # Supprimer les textes trop courts
        
        # Tokenization
        texts = df['text'].tolist()
        labels = df['label'].tolist()
        
        # Division train/validation
        train_texts, val_texts, train_labels, val_labels = train_test_split(
            texts, labels, test_size=test_size, random_state=42, stratify=labels
        )
        
        # Tokenization
        train_encodings = self.tokenizer(
            train_texts, 
            truncation=True, 
            padding=True, 
            max_length=512,
            return_tensors='pt'
        )
        
        val_encodings = self.tokenizer(
            val_texts, 
            truncation=True, 
            padding=True, 
            max_length=512,
            return_tensors='pt'
        )
        
        # Création des datasets
        train_dataset = PhishingDataset(train_encodings, train_labels)
        val_dataset = PhishingDataset(val_encodings, val_labels)
        
        logger.info(f"Données d'entraînement: {len(train_dataset)} échantillons")
        logger.info(f"Données de validation: {len(val_dataset)} échantillons")
        
        return train_dataset, val_dataset, train_texts, val_texts

class ModelTrainer:
    """Classe pour entraîner et évaluer le modèle"""
    
    def __init__(self, model_name: str = "distilbert-base-uncased"):
        self.model_name = model_name
        self.model_path = "./models/fine-tuned-phishing-detector"
        self.results_path = "./results"
        self.logs_path = "./logs"
        
        # Création des dossiers nécessaires
        os.makedirs(self.model_path, exist_ok=True)
        os.makedirs(self.results_path, exist_ok=True)
        os.makedirs(self.logs_path, exist_ok=True)
    
    def train_model(self, train_dataset: Dataset, val_dataset: Dataset) -> bool:
        """Entraîne le modèle avec les données fournies"""
        try:
            logger.info("Initialisation du modèle...")
            
            # Chargement du tokenizer et du modèle
            tokenizer = AutoTokenizer.from_pretrained(self.model_name)
            model = AutoModelForSequenceClassification.from_pretrained(
                self.model_name, 
                num_labels=2,
                problem_type="single_label_classification"
            )
            
            # Configuration de l'entraînement
            training_args = TrainingArguments(
                output_dir=self.results_path,
                num_train_epochs=5,
                per_device_train_batch_size=8,
                per_device_eval_batch_size=8,
                warmup_steps=500,
                weight_decay=0.01,
                logging_dir=self.logs_path,
                logging_steps=10,
                evaluation_strategy="steps",
                eval_steps=100,
                save_steps=500,
                load_best_model_at_end=True,
                metric_for_best_model="eval_accuracy",
                greater_is_better=True,
                save_total_limit=3,
                dataloader_num_workers=2,
                fp16=torch.cuda.is_available(),  # Utilisation de la précision mixte si GPU disponible
                report_to=None,  # Désactiver les rapports externes
            )
            
            # Initialisation du trainer
            trainer = Trainer(
                model=model,
                args=training_args,
                train_dataset=train_dataset,
                eval_dataset=val_dataset,
                callbacks=[EarlyStoppingCallback(early_stopping_patience=3)]
            )
            
            logger.info("Début de l'entraînement...")
            trainer.train()
            
            # Évaluation finale
            logger.info("Évaluation du modèle...")
            eval_results = trainer.evaluate()
            logger.info(f"Résultats d'évaluation: {eval_results}")
            
            # Sauvegarde du modèle
            logger.info("Sauvegarde du modèle...")
            trainer.save_model(self.model_path)
            tokenizer.save_pretrained(self.model_path)
            
            # Sauvegarde des métadonnées
            self._save_metadata(eval_results)
            
            logger.info(f"Modèle sauvegardé avec succès dans {self.model_path}")
            return True
            
        except Exception as e:
            logger.error(f"Erreur lors de l'entraînement: {e}")
            return False
    
    def _save_metadata(self, eval_results: Dict[str, float]):
        """Sauvegarde les métadonnées de l'entraînement"""
        metadata = {
            "model_name": self.model_name,
            "training_date": datetime.now().isoformat(),
            "evaluation_results": eval_results,
            "model_path": self.model_path,
            "version": "1.0.0"
        }
        
        metadata_path = os.path.join(self.model_path, "metadata.json")
        with open(metadata_path, 'w') as f:
            json.dump(metadata, f, indent=2)
    
    def test_model(self, test_texts: List[str], test_labels: List[int]) -> Dict[str, Any]:
        """Teste le modèle sur de nouvelles données"""
        try:
            # Chargement du modèle entraîné
            classifier = pipeline(
                "text-classification", 
                model=self.model_path,
                return_all_scores=True
            )
            
            # Prédictions
            predictions = []
            for text in test_texts:
                result = classifier(text)
                pred_label = 1 if result[0][1]['score'] > result[0][0]['score'] else 0
                predictions.append(pred_label)
            
            # Calcul des métriques
            accuracy = accuracy_score(test_labels, predictions)
            
            # Rapport de classification détaillé
            report = classification_report(
                test_labels, 
                predictions, 
                target_names=['Sûr', 'Malveillant'],
                output_dict=True
            )
            
            results = {
                "accuracy": accuracy,
                "classification_report": report,
                "predictions": predictions,
                "true_labels": test_labels
            }
            
            logger.info(f"Précision du modèle: {accuracy:.4f}")
            logger.info(f"Rapport de classification:\n{classification_report(test_labels, predictions)}")
            
            return results
            
        except Exception as e:
            logger.error(f"Erreur lors du test du modèle: {e}")
            return {}

def fine_tune_model():
    """Fonction principale pour le fine-tuning du modèle"""
    logger.info("=== DÉBUT DU PROCESSUS DE FINE-TUNING ===")
    
    # Initialisation de la base de données
    try:
        init_database()
        logger.info("Base de données initialisée")
    except Exception as e:
        logger.error(f"Erreur d'initialisation de la base de données: {e}")
        return False
    
    # Traitement des données
    processor = ThreatDataProcessor()
    df = processor.load_data_from_database(min_reports=20)  # Réduit le minimum pour les tests
    
    if df.empty:
        logger.warning("Pas assez de données pour l'entraînement. Arrêt du processus.")
        return False
    
    # Préparation des données
    train_dataset, val_dataset, train_texts, val_texts = processor.prepare_training_data(df)
    
    if train_dataset is None:
        logger.error("Erreur lors de la préparation des données")
        return False
    
    # Entraînement du modèle
    trainer = ModelTrainer()
    success = trainer.train_model(train_dataset, val_dataset)
    
    if success:
        # Test du modèle
        test_results = trainer.test_model(val_texts, [0 if 'false_positive' in text else 1 for text in val_texts])
        
        logger.info("=== FIN DU PROCESSUS DE FINE-TUNING ===")
        return True
    else:
        logger.error("Échec de l'entraînement")
        return False

def main():
    """Point d'entrée principal"""
    print("🤖 Bastion Zero - Fine-tuning du modèle IA")
    print("=" * 50)
    
    success = fine_tune_model()
    
    if success:
        print("✅ Fine-tuning terminé avec succès!")
        print("📁 Modèle sauvegardé dans ./models/fine-tuned-phishing-detector")
        print("🔄 Redémarrez le serveur pour utiliser le nouveau modèle")
    else:
        print("❌ Échec du fine-tuning")
        print("📋 Consultez les logs pour plus de détails")

if __name__ == "__main__":
    main() 