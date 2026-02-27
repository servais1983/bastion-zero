#!/usr/bin/env python3
"""
Tests pour les chemins d'exécution difficiles à atteindre:
- main.py lignes 39-60: except ImportError pour le module database (mode dégradé)
- main.py lignes 130-137: except dans le middleware Prometheus
- main.py lignes 178-187: chemin de connexion Redis en mode production
- config.py lignes 12-13: fallback pydantic v1 quand pydantic_settings absent
"""

import sys
import os
import pytest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _build_sys_modules_mocks(redis_mock=None, fail_redis_ping=False, redis_success=False):
    """Construit les mocks nécessaires pour un import propre de main.py."""
    if redis_mock is None:
        redis_mock = MagicMock()
        if redis_success:
            mock_redis_client = MagicMock()
            mock_redis_client.ping.return_value = True
            redis_mock.from_url.return_value = mock_redis_client
        elif fail_redis_ping:
            mock_redis_client = MagicMock()
            mock_redis_client.ping.side_effect = Exception("Redis connection refused")
            redis_mock.from_url.return_value = mock_redis_client
        else:
            redis_mock.from_url.side_effect = Exception("Redis not available")

    mock_prometheus = MagicMock()
    mock_prometheus.Counter.return_value = MagicMock()
    mock_prometheus.Histogram.return_value = MagicMock()
    mock_prometheus.Gauge.return_value = MagicMock()
    mock_prometheus.Summary.return_value = MagicMock()
    mock_prometheus.generate_latest.return_value = b"# metrics\n"

    return {
        'redis': redis_mock,
        'prometheus_client': mock_prometheus,
        'structlog': MagicMock(),
        'sentry_sdk': MagicMock(),
        'celery': MagicMock(),
    }


class TestMainDatabaseImportFailure:
    """Tests pour les lignes 39-60: chemin de secours quand database est indisponible."""

    def _import_main_without_database(self):
        """Importe main.py avec database=None pour déclencher le bloc except ImportError."""
        # Sauvegarder l'état actuel
        orig_main = sys.modules.pop('main', None)
        orig_db = sys.modules.get('database', '__NOTSET__')

        mocks = _build_sys_modules_mocks()
        mocks['database'] = None  # Déclenche ImportError lors de 'import database'

        fresh_main = None
        try:
            with patch.dict('sys.modules', mocks):
                import main as fresh_main
                return fresh_main, orig_main, orig_db
        except Exception:
            # Restaurer en cas d'erreur
            sys.modules.pop('main', None)
            if orig_db == '__NOTSET__':
                sys.modules.pop('database', None)
            elif orig_db is not None:
                sys.modules['database'] = orig_db
            if orig_main is not None:
                sys.modules['main'] = orig_main
            raise

    def _cleanup(self, orig_main, orig_db):
        """Nettoie sys.modules après un test de reimport."""
        sys.modules.pop('main', None)
        if orig_db == '__NOTSET__':
            sys.modules.pop('database', None)
        elif orig_db is not None:
            sys.modules['database'] = orig_db
        if orig_main is not None:
            sys.modules['main'] = orig_main

    def test_database_unavailable_sets_flag_false(self):
        """Quand database n'est pas disponible, DATABASE_AVAILABLE doit être False."""
        fresh_main, orig_main, orig_db = self._import_main_without_database()
        try:
            assert fresh_main.DATABASE_AVAILABLE is False
        finally:
            self._cleanup(orig_main, orig_db)

    def test_fallback_get_db_returns_none(self):
        """Le get_db de secours doit retourner None."""
        fresh_main, orig_main, orig_db = self._import_main_without_database()
        try:
            result = fresh_main.get_db()
            assert result is None
        finally:
            self._cleanup(orig_main, orig_db)

    def test_fallback_init_database_callable(self):
        """init_database de secours doit être appelable sans exception."""
        fresh_main, orig_main, orig_db = self._import_main_without_database()
        try:
            result = fresh_main.init_database()
            assert result is None
        finally:
            self._cleanup(orig_main, orig_db)

    def test_fallback_test_connection_callable(self):
        """test_connection de secours doit être appelable sans exception."""
        fresh_main, orig_main, orig_db = self._import_main_without_database()
        try:
            result = fresh_main.test_connection()
            assert result is None
        finally:
            self._cleanup(orig_main, orig_db)

    def test_fallback_threat_report_db_mock(self):
        """ThreatReportDB de secours doit être instanciable avec les bons attributs par défaut."""
        fresh_main, orig_main, orig_db = self._import_main_without_database()
        try:
            report = fresh_main.ThreatReportDB(url="http://test.com", report_type="phishing")
            assert report.url == "http://test.com"
            assert report.report_type == "phishing"
            assert report.status == "pending"
            assert report.confidence == 0.8
        finally:
            self._cleanup(orig_main, orig_db)

    def test_fallback_threat_report_db_defaults(self):
        """ThreatReportDB de secours doit avoir des valeurs par défaut correctes."""
        fresh_main, orig_main, orig_db = self._import_main_without_database()
        try:
            report = fresh_main.ThreatReportDB()
            assert report.id == 'mock_id'
            assert report.url == 'http://example.com'
            assert report.report_type == 'phishing'
            assert report.user_id_hash == 'mock_user'
            assert report.geographic_region == 'EU'
        finally:
            self._cleanup(orig_main, orig_db)

    def test_fallback_threat_detection_db_is_same_class(self):
        """ThreatDetectionDB de secours doit être la même classe que ThreatReportDB."""
        fresh_main, orig_main, orig_db = self._import_main_without_database()
        try:
            assert fresh_main.ThreatDetectionDB is fresh_main.ThreatReportDB
        finally:
            self._cleanup(orig_main, orig_db)


class TestMainRedisProductionPath:
    """Tests pour les lignes 178-187: chemin Redis en mode production."""

    def _import_main_production_redis_fail(self):
        """Importe main.py en mode production avec Redis qui échoue au ping."""
        orig_main = sys.modules.pop('main', None)
        orig_db = sys.modules.get('database', '__NOTSET__')

        mocks = _build_sys_modules_mocks(fail_redis_ping=True)

        fresh_main = None
        try:
            with patch.dict('sys.modules', mocks):
                with patch.dict('os.environ', {'ENVIRONMENT': 'production'}):
                    import main as fresh_main
                    return fresh_main, orig_main, orig_db
        except Exception:
            sys.modules.pop('main', None)
            if orig_db == '__NOTSET__':
                sys.modules.pop('database', None)
            elif orig_db is not None:
                sys.modules['database'] = orig_db
            if orig_main is not None:
                sys.modules['main'] = orig_main
            raise

    def _import_main_production_redis_success(self):
        """Importe main.py en mode production avec Redis qui réussit."""
        orig_main = sys.modules.pop('main', None)
        orig_db = sys.modules.get('database', '__NOTSET__')

        mocks = _build_sys_modules_mocks(redis_success=True)

        try:
            with patch.dict('sys.modules', mocks):
                with patch.dict('os.environ', {'ENVIRONMENT': 'production'}):
                    import main as fresh_main
                    return fresh_main, orig_main, orig_db
        except Exception:
            sys.modules.pop('main', None)
            if orig_db == '__NOTSET__':
                sys.modules.pop('database', None)
            elif orig_db is not None:
                sys.modules['database'] = orig_db
            if orig_main is not None:
                sys.modules['main'] = orig_main
            raise

    def _cleanup(self, orig_main, orig_db):
        sys.modules.pop('main', None)
        if orig_db == '__NOTSET__':
            sys.modules.pop('database', None)
        elif orig_db is not None:
            sys.modules['database'] = orig_db
        if orig_main is not None:
            sys.modules['main'] = orig_main

    def test_redis_unavailable_production_sets_available_false(self):
        """En mode production avec Redis KO, REDIS_AVAILABLE doit être False (lignes 184-187)."""
        fresh_main, orig_main, orig_db = self._import_main_production_redis_fail()
        try:
            assert fresh_main.REDIS_AVAILABLE is False
            assert fresh_main.redis_client is None
        finally:
            self._cleanup(orig_main, orig_db)

    def test_redis_available_production_sets_available_true(self):
        """En mode production avec Redis OK, REDIS_AVAILABLE doit être True (lignes 179-183)."""
        fresh_main, orig_main, orig_db = self._import_main_production_redis_success()
        try:
            assert fresh_main.REDIS_AVAILABLE is True
            assert fresh_main.redis_client is not None
        finally:
            self._cleanup(orig_main, orig_db)


class TestPrometheusMiddlewareException:
    """Tests pour les lignes 130-137: except dans le middleware Prometheus."""

    def test_middleware_exception_reraises(self):
        """Le middleware Prometheus doit re-lever l'exception (lignes 130-137)."""
        import main
        import asyncio

        mock_request = MagicMock()
        mock_request.method = "GET"
        mock_request.url.path = "/test"

        async def failing_call_next(request):
            raise RuntimeError("ASGI internal error")

        async def run_middleware():
            await main.prometheus_middleware(mock_request, failing_call_next)

        with pytest.raises(RuntimeError, match="ASGI internal error"):
            asyncio.run(run_middleware())

    def test_middleware_exception_increments_counter(self):
        """Le middleware Prometheus doit incrémenter REQUEST_COUNT pour les erreurs."""
        import main
        import asyncio

        mock_request = MagicMock()
        mock_request.method = "POST"
        mock_request.url.path = "/api/test"

        mock_counter_labels = MagicMock()
        mock_counter = MagicMock()
        mock_counter.labels.return_value = mock_counter_labels

        async def failing_call_next(request):
            raise ValueError("Test error")

        async def run_middleware():
            await main.prometheus_middleware(mock_request, failing_call_next)

        with patch.object(main, 'REQUEST_COUNT', mock_counter):
            with pytest.raises(ValueError):
                asyncio.run(run_middleware())

        mock_counter.labels.assert_called_with(
            method="POST",
            endpoint="/api/test",
            status=500
        )
        mock_counter_labels.inc.assert_called_once()


class TestMainAllowedOriginsFromEnv:
    """Test ligne 102: ALLOWED_ORIGINS chargé depuis la variable d'environnement."""

    def _cleanup(self, orig_main, orig_db):
        sys.modules.pop('main', None)
        if orig_db == '__NOTSET__':
            sys.modules.pop('database', None)
        elif orig_db is not None:
            sys.modules['database'] = orig_db
        if orig_main is not None:
            sys.modules['main'] = orig_main

    def test_allowed_origins_parsed_from_env(self):
        """Quand ALLOWED_ORIGINS est défini, il doit être parsé correctement (ligne 102)."""
        orig_main = sys.modules.pop('main', None)
        orig_db = sys.modules.get('database', '__NOTSET__')

        mocks = _build_sys_modules_mocks()

        try:
            with patch.dict('sys.modules', mocks):
                with patch.dict('os.environ', {
                    'ALLOWED_ORIGINS': 'https://app.example.com,https://admin.example.com'
                }):
                    import main as fresh_main
                    assert 'https://app.example.com' in fresh_main.ALLOWED_ORIGINS
                    assert 'https://admin.example.com' in fresh_main.ALLOWED_ORIGINS
                    assert len(fresh_main.ALLOWED_ORIGINS) == 2
        finally:
            self._cleanup(orig_main, orig_db)
