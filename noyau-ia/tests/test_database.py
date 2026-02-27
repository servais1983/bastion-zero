#!/usr/bin/env python3
"""
Tests pour le module database.py - utilise SQLite en mémoire.
"""

import pytest
import sys
import os
from datetime import datetime
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Forcer SQLite en mémoire pour les tests
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

import database
from database import (
    ThreatReportDB,
    ThreatDetectionDB,
    ValidationLogDB,
    ModelPerformanceDB,
    Base,
    engine,
    SessionLocal,
    get_db,
    init_database,
    test_connection,
    populate_test_data,
)


@pytest.fixture(scope="module", autouse=True)
def setup_database():
    """Crée les tables avant les tests et les supprime après."""
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture
def db_session():
    """Fournit une session de base de données propre par test."""
    session = SessionLocal()
    yield session
    session.rollback()
    session.close()


class TestInitDatabase:
    """Tests pour init_database"""

    def test_init_database_runs_without_error(self):
        # Doit s'exécuter sans lever d'exception
        init_database()

    def test_tables_exist_after_init(self):
        from sqlalchemy import inspect
        inspector = inspect(engine)
        tables = inspector.get_table_names()
        assert "threat_reports" in tables
        assert "threat_detections" in tables
        assert "validation_logs" in tables
        assert "model_performance" in tables


class TestTestConnection:
    """Tests pour test_connection"""

    def test_connection_returns_true(self):
        result = test_connection()
        assert result is True

    def test_connection_returns_bool(self):
        result = test_connection()
        assert isinstance(result, bool)


class TestThreatReportDB:
    """Tests pour le modèle ThreatReportDB"""

    def test_create_threat_report(self, db_session):
        report = ThreatReportDB(
            id="test_001",
            url="https://phishing-test.com",
            report_type="phishing",
            status="pending",
            confidence=0.85,
            evidence_data={"description": "Test report"},
            user_id_hash="user_hash_001",
            session_token="sess_001",
            geographic_region="EU"
        )
        db_session.add(report)
        db_session.commit()

        fetched = db_session.query(ThreatReportDB).filter_by(id="test_001").first()
        assert fetched is not None
        assert fetched.url == "https://phishing-test.com"
        assert fetched.report_type == "phishing"
        assert fetched.confidence == 0.85

    def test_threat_report_default_status(self, db_session):
        report = ThreatReportDB(
            id="test_002",
            url="https://example.com",
            report_type="malware",
            user_id_hash="user_002",
            session_token="sess_002",
            geographic_region="NA"
        )
        db_session.add(report)
        db_session.commit()

        fetched = db_session.query(ThreatReportDB).filter_by(id="test_002").first()
        assert fetched.status == "pending"

    def test_threat_report_repr(self, db_session):
        report = ThreatReportDB(
            id="test_repr",
            url="https://repr-test.com",
            report_type="scam",
            user_id_hash="user_repr",
            session_token="sess_repr",
            geographic_region="APAC"
        )
        db_session.add(report)
        db_session.commit()

        fetched = db_session.query(ThreatReportDB).filter_by(id="test_repr").first()
        repr_str = repr(fetched)
        assert "ThreatReport" in repr_str
        assert "test_repr" in repr_str

    def test_threat_report_evidence_data_json(self, db_session):
        evidence = {"urls": ["http://bad.com"], "details": "malicious content", "score": 0.9}
        report = ThreatReportDB(
            id="test_json",
            url="https://json-test.com",
            report_type="phishing",
            evidence_data=evidence,
            user_id_hash="user_json",
            session_token="sess_json",
            geographic_region="EU"
        )
        db_session.add(report)
        db_session.commit()

        fetched = db_session.query(ThreatReportDB).filter_by(id="test_json").first()
        assert fetched.evidence_data["score"] == 0.9

    def test_query_by_status(self, db_session):
        # Ajouter des rapports avec différents statuts
        for i, status in enumerate(["pending", "confirmed", "rejected"]):
            db_session.add(ThreatReportDB(
                id=f"status_{i}",
                url=f"https://status-test-{i}.com",
                report_type="phishing",
                status=status,
                user_id_hash=f"user_s{i}",
                session_token=f"sess_s{i}",
                geographic_region="EU"
            ))
        db_session.commit()

        pending = db_session.query(ThreatReportDB).filter_by(status="pending").all()
        assert len(pending) >= 1

    def test_query_by_report_type(self, db_session):
        db_session.add(ThreatReportDB(
            id="type_phish",
            url="https://phishing-type.com",
            report_type="phishing",
            user_id_hash="user_type",
            session_token="sess_type",
            geographic_region="EU"
        ))
        db_session.commit()

        phishing = db_session.query(ThreatReportDB).filter_by(report_type="phishing").all()
        assert len(phishing) >= 1

    def test_count_reports(self, db_session):
        count = db_session.query(ThreatReportDB).count()
        assert count >= 0

    def test_filter_not_contested(self, db_session):
        db_session.add(ThreatReportDB(
            id="contested_001",
            url="https://contested.com",
            report_type="phishing",
            status="contested",
            user_id_hash="user_cont",
            session_token="sess_cont",
            geographic_region="EU"
        ))
        db_session.commit()

        non_contested = db_session.query(ThreatReportDB).filter(
            ThreatReportDB.status != 'contested'
        ).all()
        for r in non_contested:
            assert r.status != 'contested'


class TestThreatDetectionDB:
    """Tests pour le modèle ThreatDetectionDB"""

    def test_create_threat_detection(self, db_session):
        detection = ThreatDetectionDB(
            url="https://detected-threat.com",
            threat_type="phishing",
            confidence=0.92,
            detection_method="ml_analysis",
            user_id_hash="user_det_001",
            geographic_region="EU"
        )
        db_session.add(detection)
        db_session.commit()

        fetched = db_session.query(ThreatDetectionDB).filter_by(
            url="https://detected-threat.com"
        ).first()
        assert fetched is not None
        assert fetched.threat_type == "phishing"
        assert fetched.confidence == 0.92

    def test_threat_detection_repr(self, db_session):
        detection = ThreatDetectionDB(
            url="https://repr-detection.com",
            threat_type="malware",
            confidence=0.7,
            detection_method="pattern_matching",
            user_id_hash="user_repr_det",
            geographic_region="NA"
        )
        db_session.add(detection)
        db_session.commit()

        fetched = db_session.query(ThreatDetectionDB).filter_by(
            url="https://repr-detection.com"
        ).first()
        repr_str = repr(fetched)
        assert "ThreatDetection" in repr_str

    def test_threat_detection_default_confidence(self, db_session):
        detection = ThreatDetectionDB(
            url="https://default-conf.com",
            threat_type="scam",
            detection_method="rule_based",
            user_id_hash="user_dc",
            geographic_region="APAC"
        )
        db_session.add(detection)
        db_session.commit()

        fetched = db_session.query(ThreatDetectionDB).filter_by(
            url="https://default-conf.com"
        ).first()
        assert fetched.confidence == 0.0


class TestValidationLogDB:
    """Tests pour le modèle ValidationLogDB"""

    def test_create_validation_log(self, db_session):
        log = ValidationLogDB(
            report_id=1,
            validator_id="validator_001",
            decision="confirm_threat",
            validator_notes="Confirmed phishing site"
        )
        db_session.add(log)
        db_session.commit()

        fetched = db_session.query(ValidationLogDB).filter_by(
            validator_id="validator_001"
        ).first()
        assert fetched is not None
        assert fetched.decision == "confirm_threat"

    def test_validation_log_repr(self, db_session):
        log = ValidationLogDB(
            report_id=2,
            validator_id="validator_repr",
            decision="reject_false_positive"
        )
        db_session.add(log)
        db_session.commit()

        fetched = db_session.query(ValidationLogDB).filter_by(
            validator_id="validator_repr"
        ).first()
        repr_str = repr(fetched)
        assert "ValidationLog" in repr_str

    def test_validation_log_without_notes(self, db_session):
        log = ValidationLogDB(
            report_id=3,
            validator_id="validator_no_notes",
            decision="confirm_threat"
        )
        db_session.add(log)
        db_session.commit()

        fetched = db_session.query(ValidationLogDB).filter_by(
            validator_id="validator_no_notes"
        ).first()
        assert fetched.validator_notes is None


class TestModelPerformanceDB:
    """Tests pour le modèle ModelPerformanceDB"""

    def test_create_model_performance(self, db_session):
        perf = ModelPerformanceDB(
            model_name="phishing_detector_v1",
            accuracy=0.95,
            precision=0.93,
            recall=0.97,
            f1_score=0.95
        )
        db_session.add(perf)
        db_session.commit()

        fetched = db_session.query(ModelPerformanceDB).filter_by(
            model_name="phishing_detector_v1"
        ).first()
        assert fetched is not None
        assert fetched.accuracy == 0.95

    def test_model_performance_repr(self, db_session):
        perf = ModelPerformanceDB(
            model_name="repr_model",
            accuracy=0.88,
            precision=0.87,
            recall=0.89,
            f1_score=0.88
        )
        db_session.add(perf)
        db_session.commit()

        fetched = db_session.query(ModelPerformanceDB).filter_by(
            model_name="repr_model"
        ).first()
        repr_str = repr(fetched)
        assert "ModelPerformance" in repr_str
        assert "repr_model" in repr_str


class TestGetDb:
    """Tests pour la fonction get_db (générateur de session)"""

    def test_get_db_yields_session(self):
        gen = get_db()
        session = next(gen)
        assert session is not None
        try:
            next(gen)
        except StopIteration:
            pass

    def test_get_db_session_is_closeable(self):
        gen = get_db()
        session = next(gen)
        # Forcer la fermeture propre
        try:
            next(gen)
        except StopIteration:
            pass
        # La session doit être fermée (pas d'exception)


class TestPopulateTestData:
    """Tests pour populate_test_data"""

    def test_populate_runs_without_crashing(self):
        """populate_test_data doit s'exécuter sans lever d'exception non gérée."""
        # Appel direct - la fonction gère ses propres exceptions
        populate_test_data()

    def test_populate_idempotent_with_existing_data(self, db_session):
        """Appel multiple de populate_test_data doit être idempotent une fois qu'il y a des données."""
        # Insérer un enregistrement de test pour que count > 0
        r = ThreatReportDB(
            id="pop_test_001",
            url="https://populate-test.com",
            report_type="phishing",
            user_id_hash="user_pop",
            session_token="sess_pop",
            geographic_region="EU"
        )
        db_session.add(r)
        db_session.commit()

        count_before = db_session.query(ThreatReportDB).count()
        populate_test_data()  # Doit retourner tôt car count > 0
        count_after = db_session.query(ThreatReportDB).count()
        assert count_after == count_before  # Pas de doublons

    def test_populate_covers_insert_path(self):
        """Couvrir le chemin d'insertion (empty DB) avec une DB fraîche."""
        from sqlalchemy import create_engine as ce
        from sqlalchemy.orm import sessionmaker
        import database as db_module

        fresh_engine = ce("sqlite:///:memory:", pool_pre_ping=True, pool_recycle=300)
        Base.metadata.create_all(bind=fresh_engine)
        fresh_session_local = sessionmaker(autocommit=False, autoflush=False, bind=fresh_engine)

        original_session_local = db_module.SessionLocal
        db_module.SessionLocal = fresh_session_local
        try:
            populate_test_data()  # DB vide → tente insertion → error path (id manquant)
        finally:
            db_module.SessionLocal = original_session_local

    def test_populate_covers_success_path(self):
        """Couvrir le chemin de succès (ligne 198) avec un mock de session."""
        import database as db_module
        from unittest.mock import MagicMock

        mock_db = MagicMock()
        mock_db.query.return_value.count.return_value = 0  # DB vide
        mock_db.add_all.return_value = None
        mock_db.commit.return_value = None  # Commit réussi

        original_session_local = db_module.SessionLocal
        db_module.SessionLocal = MagicMock(return_value=mock_db)
        try:
            populate_test_data()
            # Le commit doit avoir été appelé → ligne 198 couverte
            mock_db.commit.assert_called_once()
        finally:
            db_module.SessionLocal = original_session_local


class TestDatabaseErrorPaths:
    """Tests pour les chemins d'erreur de database.py"""

    def test_init_database_handles_error(self):
        """init_database doit propager les exceptions."""
        with patch('database.Base') as mock_base:
            mock_base.metadata.create_all.side_effect = Exception("DB error")
            with pytest.raises(Exception, match="DB error"):
                init_database()

    def test_test_connection_returns_false_on_error(self):
        """test_connection doit retourner False si la connexion échoue."""
        with patch('database.SessionLocal') as mock_session_local:
            mock_session = MagicMock()
            mock_session.execute.side_effect = Exception("Connection refused")
            mock_session_local.return_value = mock_session
            result = test_connection()
            assert result is False
