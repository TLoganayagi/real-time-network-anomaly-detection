# Enhanced ML Pipeline
# NetGuard AI - Advanced Machine Learning Pipeline

import asyncio
import logging
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.neural_network import MLPClassifier
import joblib
import os
from datetime import datetime
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.metrics import roc_auc_score
from typing import Dict, List, Optional
import json

logger = logging.getLogger(__name__)


class EnhancedMLPipeline:
    def __init__(self, data_path: str = "../data", model_path: str = "../models", processed_path: str = "../processed"):
        self.data_path = data_path
        self.model_path = model_path
        self.processed_path = processed_path

        # Model configurations
        self.models = {
            'isolation_forest': {
                'model': IsolationForest(contamination=0.1, random_state=42),
                'type': 'unsupervised'
            },
            'one_class_svm': {
                'model': OneClassSVM(gamma='scale', nu=0.1),
                'type': 'unsupervised'
            },
            'random_forest': {
                'model': RandomForestClassifier(n_estimators=100, random_state=42),
                'type': 'supervised'
            },
            'neural_network': {
                'model': MLPClassifier(hidden_layer_sizes=(100, 50), max_iter=500, random_state=42),
                'type': 'supervised'
            }
        }

        # Ensemble configuration
        self.ensemble_weights = {
            'isolation_forest': 0.3,
            'one_class_svm': 0.2,
            'random_forest': 0.3,
            'neural_network': 0.2
        }

        # Feature engineering configuration
        self.feature_columns = [
            'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes',
            'rate', 'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss', 'sinpkt',
            'dinpkt', 'sjit', 'djit', 'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt',
            'synack', 'ackdat', 'smean', 'dmean', 'trans_depth', 'response_body_len',
            'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm',
            'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd',
            'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports'
        ]

        # Enhanced features
        self.enhanced_features = [
            'hour_of_day', 'day_of_week', 'is_weekend', 'packet_size_ratio',
            'connection_duration', 'packets_per_second', 'bytes_per_packet',
            'protocol_diversity', 'port_diversity', 'ip_entropy'
        ]

        self.all_features = self.feature_columns + self.enhanced_features

        # Model performance tracking
        self.model_performance = {}

    async def load_and_preprocess_data(self) -> tuple[pd.DataFrame, pd.DataFrame]:
        """Load and preprocess training data with enhanced features"""
        logger.info("📊 Loading and preprocessing data...")

        # Load original datasets
        training_files = [
            'UNSW_NB15_training-set.csv',
            'UNSW_NB15_testing-set.csv'
        ]

        dataframes = []
        for file in training_files:
            file_path = os.path.join(self.data_path, file)
            if os.path.exists(file_path):
                df = pd.read_csv(file_path)
                dataframes.append(df)
                logger.info(f"Loaded {len(df)} records from {file}")

        if not dataframes:
            raise FileNotFoundError("No training data files found")

        # Combine datasets
        combined_df = pd.concat(dataframes, ignore_index=True)

        # Enhanced feature engineering
        enhanced_df = self._engineer_features(combined_df)

        # Prepare features and labels
        X = enhanced_df[self.all_features].copy()
        y = enhanced_df['label'] if 'label' in enhanced_df.columns else enhanced_df['attack_cat']

        # Handle missing values
        X = self._handle_missing_values(X)

        # Encode categorical features
        X = self._encode_categorical_features(X)

        logger.info(f"✅ Preprocessed {len(X)} samples with {len(X.columns)} features")

        return X, y

    def _engineer_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Engineer enhanced features from raw data"""
        logger.info("🔧 Engineering enhanced features...")

        enhanced_df = df.copy()

        # Time-based features (simulated since we don't have timestamps)
        enhanced_df['hour_of_day'] = np.random.randint(0, 24, len(df))
        enhanced_df['day_of_week'] = np.random.randint(0, 7, len(df))
        enhanced_df['is_weekend'] = (enhanced_df['day_of_week'] >= 5).astype(int)

        # Network-based features
        enhanced_df['packet_size_ratio'] = enhanced_df['sbytes'] / (enhanced_df['dbytes'] + 1)
        enhanced_df['connection_duration'] = enhanced_df.get('dur', 0)
        enhanced_df['packets_per_second'] = (enhanced_df['spkts'] + enhanced_df['dpkts']) / (enhanced_df['dur'] + 1)
        enhanced_df['bytes_per_packet'] = (
            (enhanced_df['sbytes'] + enhanced_df['dbytes']) /
            (enhanced_df['spkts'] + enhanced_df['dpkts'] + 1)
        )

        # Protocol and port diversity (simplified)
        enhanced_df['protocol_diversity'] = enhanced_df['proto'].apply(lambda x: hash(str(x)) % 10)
        enhanced_df['port_diversity'] = enhanced_df.get('sport', 0) % 100

        # IP entropy (simplified)
        enhanced_df['ip_entropy'] = enhanced_df.apply(lambda row: self._calculate_ip_entropy(row), axis=1)

        return enhanced_df

    def _calculate_ip_entropy(self, row) -> float:
        """Calculate simplified IP entropy"""
        # This is a simplified version - in practice you'd use actual IP addresses
        src_ip_parts = str(row.get('srcip', '0.0.0.0')).split('.')
        dst_ip_parts = str(row.get('dstip', '0.0.0.0')).split('.')

        # Simple entropy calculation based on IP octets
        all_octets = src_ip_parts + dst_ip_parts
        unique_octets = len(set(all_octets))

        return unique_octets / 8.0  # Normalized entropy

    def _handle_missing_values(self, X: pd.DataFrame) -> pd.DataFrame:
        """Handle missing values in the dataset"""
        # Fill numeric columns with median
        numeric_columns = X.select_dtypes(include=[np.number]).columns
        X[numeric_columns] = X[numeric_columns].fillna(X[numeric_columns].median())

        # Fill categorical columns with mode
        categorical_columns = X.select_dtypes(include=['object']).columns
        for col in categorical_columns:
            X[col] = X[col].fillna(X[col].mode().iloc[0] if not X[col].mode().empty else 'unknown')

        return X

    def _encode_categorical_features(self, X: pd.DataFrame) -> pd.DataFrame:
        """Encode categorical features"""
        categorical_columns = X.select_dtypes(include=['object']).columns

        for col in categorical_columns:
            le = LabelEncoder()
            X[col] = le.fit_transform(X[col].astype(str))

            # Save encoder for later use
            encoder_path = os.path.join(self.processed_path, f"{col}_encoder.joblib")
            joblib.dump(le, encoder_path)

        return X

    async def train_models(self, X: pd.DataFrame, y: pd.Series) -> Dict:
        """Train all models with hyperparameter optimization"""
        logger.info("🤖 Training enhanced ML models...")

        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )

        # Scale features
        scaler = StandardScaler()
        X_train_scaled = scaler.fit_transform(X_train)
        X_test_scaled = scaler.transform(X_test)

        # Save scaler
        scaler_path = os.path.join(self.processed_path, "enhanced_scaler.joblib")
        joblib.dump(scaler, scaler_path)

        trained_models = {}

        for model_name, model_config in self.models.items():
            logger.info(f"Training {model_name}...")

            model = model_config['model']
            model_type = model_config['type']

            try:
                if model_type == 'supervised':
                    # Convert multi-class to binary (normal vs anomaly)
                    y_binary = (y_train != 'normal').astype(int) if y_train.dtype == 'object' else y_train
                    y_test_binary = (y_test != 'normal').astype(int) if y_test.dtype == 'object' else y_test

                    # Hyperparameter optimization
                    optimized_model = await self._optimize_hyperparameters(
                        model, X_train_scaled, y_binary, model_name
                    )

                    # Train optimized model
                    optimized_model.fit(X_train_scaled, y_binary)

                    # Evaluate
                    y_pred = optimized_model.predict(X_test_scaled)
                    y_pred_proba = (
                        optimized_model.predict_proba(X_test_scaled)[:, 1]
                        if hasattr(optimized_model, 'predict_proba') else y_pred
                    )

                    performance = self._evaluate_supervised_model(y_test_binary, y_pred, y_pred_proba, model_name)

                else:  # unsupervised
                    # Train on normal data only
                    normal_mask = (y_train == 'normal') if y_train.dtype == 'object' else (y_train == 0)
                    X_normal = X_train_scaled[normal_mask]

                    model.fit(X_normal)

                    # Evaluate
                    y_pred = model.predict(X_test_scaled)
                    y_pred = (y_pred == -1).astype(int)  # Convert outliers to 1

                    y_test_binary = (y_test != 'normal').astype(int) if y_test.dtype == 'object' else y_test
                    performance = self._evaluate_unsupervised_model(y_test_binary, y_pred, model_name)

                    optimized_model = model

                # Save model
                model_path = os.path.join(self.model_path, f"enhanced_{model_name}.joblib")
                joblib.dump(optimized_model, model_path)

                trained_models[model_name] = {
                    'model': optimized_model,
                    'performance': performance,
                    'model_path': model_path
                }

                self.model_performance[model_name] = performance

                logger.info(f"✅ {model_name} trained successfully - AUC: {performance.get('auc', 'N/A')}")

            except Exception as e:
                logger.error(f"❌ Error training {model_name}: {e}")
                continue

        # Train ensemble model
        ensemble_model = await self._train_ensemble(trained_models, X_test_scaled, y_test)
        if ensemble_model:
            trained_models['ensemble'] = ensemble_model

        return trained_models

    async def _optimize_hyperparameters(self, model, X_train, y_train, model_name: str):
        """Optimize hyperparameters using GridSearchCV"""
        param_grids = {
            'random_forest': {
                'n_estimators': [50, 100, 200],
                'max_depth': [10, 20, None],
                'min_samples_split': [2, 5, 10]
            },
            'neural_network': {
                'hidden_layer_sizes': [(50,), (100,), (100, 50)],
                'alpha': [0.001, 0.01, 0.1],
                'learning_rate_init': [0.001, 0.01]
            }
        }

        if model_name in param_grids:
            logger.info(f"Optimizing hyperparameters for {model_name}...")

            grid_search = GridSearchCV(
                model, param_grids[model_name],
                cv=3, scoring='roc_auc', n_jobs=-1
            )

            grid_search.fit(X_train, y_train)

            logger.info(f"Best parameters for {model_name}: {grid_search.best_params_}")
            return grid_search.best_estimator_

        return model

    def _evaluate_supervised_model(self, y_true, y_pred, y_pred_proba, model_name: str) -> Dict:
        """Evaluate supervised model performance"""
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

        performance = {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision': precision_score(y_true, y_pred, average='weighted'),
            'recall': recall_score(y_true, y_pred, average='weighted'),
            'f1': f1_score(y_true, y_pred, average='weighted'),
            'auc': roc_auc_score(y_true, y_pred_proba),
            'model_type': 'supervised'
        }

        return performance

    def _evaluate_unsupervised_model(self, y_true, y_pred, model_name: str) -> Dict:
        """Evaluate unsupervised model performance"""
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

        performance = {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision': precision_score(y_true, y_pred, average='weighted', zero_division=0),
            'recall': recall_score(y_true, y_pred, average='weighted', zero_division=0),
            'f1': f1_score(y_true, y_pred, average='weighted', zero_division=0),
            'model_type': 'unsupervised'
        }

        return performance

    async def _train_ensemble(self, trained_models: Dict, X_test, y_test) -> Optional[Dict]:
        """Train ensemble model combining all individual models"""
        logger.info("🎯 Training ensemble model...")

        try:
            # Get predictions from all models
            ensemble_predictions = []

            for model_name, model_info in trained_models.items():
                model = model_info['model']

                if hasattr(model, 'predict_proba'):
                    pred_proba = model.predict_proba(X_test)
                    if pred_proba.shape[1] > 1:
                        predictions = pred_proba[:, 1]  # Probability of positive class
                    else:
                        predictions = pred_proba[:, 0]
                else:
                    predictions = model.predict(X_test)
                    # Convert -1/1 to 0/1 probability-like scores
                    predictions = (predictions + 1) / 2

                ensemble_predictions.append(predictions)

            # Weighted ensemble
            ensemble_predictions = np.array(ensemble_predictions).T
            weights = np.array([self.ensemble_weights.get(name, 0.25) for name in trained_models.keys()])

            final_predictions = np.average(ensemble_predictions, axis=1, weights=weights)
            binary_predictions = (final_predictions > 0.5).astype(int)

            # Evaluate ensemble
            y_test_binary = (y_test != 'normal').astype(int) if y_test.dtype == 'object' else y_test
            performance = self._evaluate_supervised_model(
                y_test_binary, binary_predictions, final_predictions, 'ensemble'
            )

            # Save ensemble configuration
            ensemble_config = {
                'models': list(trained_models.keys()),
                'weights': weights.tolist(),
                'performance': performance
            }

            config_path = os.path.join(self.model_path, "ensemble_config.json")
            with open(config_path, 'w') as f:
                json.dump(ensemble_config, f, indent=2)

            logger.info(f"✅ Ensemble model trained - AUC: {performance['auc']:.3f}")

            return {
                'config': ensemble_config,
                'performance': performance,
                'config_path': config_path
            }

        except Exception as e:
            logger.error(f"❌ Error training ensemble: {e}")
            return None

    async def evaluate_models(self, trained_models: Dict) -> Dict:
        """Comprehensive model evaluation"""
        logger.info("📈 Evaluating model performance...")

        evaluation_results = {
            'timestamp': datetime.now().isoformat(),
            'models': {},
            'best_model': None,
            'ensemble_available': 'ensemble' in trained_models
        }

        best_auc = 0
        best_model_name = None

        for model_name, model_info in trained_models.items():
            performance = model_info.get('performance', {})

            evaluation_results['models'][model_name] = {
                'performance': performance,
                'model_path': model_info.get('model_path', ''),
                'timestamp': datetime.now().isoformat()
            }

            # Track best model
            auc = performance.get('auc', 0)
            if auc > best_auc:
                best_auc = auc
                best_model_name = model_name

        evaluation_results['best_model'] = best_model_name

        # Save evaluation results
        results_path = os.path.join(self.processed_path, "model_evaluation.json")
        with open(results_path, 'w') as f:
            json.dump(evaluation_results, f, indent=2)

        logger.info(f"✅ Model evaluation completed. Best model: {best_model_name} (AUC: {best_auc:.3f})")

        return evaluation_results

    async def retrain_models(self) -> Dict:
        """Retrain models with latest data"""
        logger.info("🔄 Starting model retraining...")

        try:
            # Load and preprocess data
            X, y = await self.load_and_preprocess_data()

            # Train models
            trained_models = await self.train_models(X, y)

            # Evaluate models
            evaluation_results = await self.evaluate_models(trained_models)

            # Update model metadata
            metadata = {
                'last_training': datetime.now().isoformat(),
                'data_samples': len(X),
                'features': len(X.columns),
                'models_trained': list(trained_models.keys()),
                'best_model': evaluation_results['best_model'],
                'performance_summary': {
                    name: info['performance']
                    for name, info in evaluation_results['models'].items()
                }
            }

            metadata_path = os.path.join(self.model_path, "training_metadata.json")
            with open(metadata_path, 'w') as f:
                json.dump(metadata, f, indent=2)

            logger.info("✅ Model retraining completed successfully")

            return {
                'status': 'success',
                'models_trained': list(trained_models.keys()),
                'best_model': evaluation_results['best_model'],
                'metadata': metadata
            }

        except Exception as e:
            logger.error(f"❌ Model retraining failed: {e}")
            return {
                'status': 'failed',
                'error': str(e),
                'timestamp': datetime.now().isoformat()
            }

    async def predict_anomaly(self, features: Dict, use_ensemble: bool = True) -> Dict:
        """Predict anomaly using trained models"""
        try:
            # Load models and preprocessor
            models = self._load_trained_models()
            scaler = joblib.load(os.path.join(self.processed_path, "enhanced_scaler.joblib"))

            # Prepare features
            feature_vector = self._prepare_feature_vector(features)
            scaled_features = scaler.transform([feature_vector])

            if use_ensemble and 'ensemble' in models:
                # Use ensemble prediction
                return await self._ensemble_predict(models, scaled_features[0])
            else:
                # Use best single model
                best_model_name = self._get_best_model_name()
                model = models.get(best_model_name)

                if model:
                    if hasattr(model, 'predict_proba'):
                        pred_proba = model.predict_proba([scaled_features[0]])[0]
                        anomaly_score = pred_proba[1] if len(pred_proba) > 1 else pred_proba[0]
                    else:
                        prediction = model.predict([scaled_features[0]])[0]
                        anomaly_score = (prediction + 1) / 2 if prediction == -1 else prediction

                    return {
                        'anomaly_score': float(anomaly_score),
                        'is_anomaly': anomaly_score > 0.5,
                        'model_used': best_model_name,
                        'confidence': abs(anomaly_score - 0.5) * 2
                    }

        except Exception as e:
            logger.error(f"Prediction error: {e}")
            return {
                'anomaly_score': 0.0,
                'is_anomaly': False,
                'error': str(e)
            }

    def _load_trained_models(self) -> Dict:
        """Load all trained models"""
        models = {}

        for model_name in self.models.keys():
            model_path = os.path.join(self.model_path, f"enhanced_{model_name}.joblib")
            if os.path.exists(model_path):
                models[model_name] = joblib.load(model_path)

        return models

    def _get_best_model_name(self) -> str:
        """Get the best performing model name"""
        evaluation_path = os.path.join(self.processed_path, "model_evaluation.json")

        if os.path.exists(evaluation_path):
            with open(evaluation_path, 'r') as f:
                evaluation = json.load(f)
                return evaluation.get('best_model', 'isolation_forest')

        return 'isolation_forest'  # fallback

    def _prepare_feature_vector(self, features: Dict) -> List[float]:
        """Prepare feature vector for prediction"""
        feature_vector = []

        for feature_name in self.all_features:
            value = features.get(feature_name, 0)

            # Handle categorical features (simplified)
            if isinstance(value, str):
                value = hash(value) % 1000  # Simple hash encoding

            feature_vector.append(float(value))

        return feature_vector

    async def _ensemble_predict(self, models: Dict, features: np.ndarray) -> Dict:
        """Make ensemble prediction"""
        predictions = []
        model_names = []

        for model_name, model in models.items():
            if model_name == 'ensemble':
                continue

            try:
                if hasattr(model, 'predict_proba'):
                    pred_proba = model.predict_proba([features])[0]
                    pred = pred_proba[1] if len(pred_proba) > 1 else pred_proba[0]
                else:
                    pred = model.predict([features])[0]
                    pred = (pred + 1) / 2 if pred == -1 else pred

                predictions.append(pred)
                model_names.append(model_name)

            except Exception as e:
                logger.warning(f"Error in {model_name} prediction: {e}")
                continue

        if predictions:
            # Weighted average
            weights = [self.ensemble_weights.get(name, 0.25) for name in model_names]
            ensemble_score = np.average(predictions, weights=weights)

            return {
                'anomaly_score': float(ensemble_score),
                'is_anomaly': ensemble_score > 0.5,
                'model_used': 'ensemble',
                'individual_predictions': dict(zip(model_names, predictions)),
                'confidence': abs(ensemble_score - 0.5) * 2
            }

        return {
            'anomaly_score': 0.0,
            'is_anomaly': False,
            'error': 'No models available for prediction'
        }


# CLI interface for training
if __name__ == "__main__":
    async def main():
        pipeline = EnhancedMLPipeline()

        # Train models
        result = await pipeline.retrain_models()

        if result['status'] == 'success':
            print("✅ Model training completed successfully!")
            print(f"Best model: {result['best_model']}")
            print(f"Models trained: {', '.join(result['models_trained'])}")
        else:
            print(f"❌ Model training failed: {result['error']}")

    asyncio.run(main())
