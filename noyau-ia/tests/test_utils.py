#!/usr/bin/env python3
"""
Tests pour les modules utilitaires stubs de Bastion Zero :
celery.py, structlog.py, sentry_sdk.py, redis_client.py, email_validator.py
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestMockCelery:
    """Tests pour le module celery.py (mock de développement)"""

    def setup_method(self):
        import celery as celery_module
        self.celery_module = celery_module

    def test_app_instance_exists(self):
        assert self.celery_module.app is not None

    def test_task_decorator_returns_function(self):
        @self.celery_module.app.task
        def dummy_task():
            return 42

        assert callable(dummy_task)

    def test_task_decorator_with_args(self):
        @self.celery_module.app.task(bind=True, max_retries=3)
        def dummy_task_with_args():
            return "done"

        assert callable(dummy_task_with_args)

    def test_task_preserves_function_behavior(self):
        # Le mock @task() avec parenthèses préserve la fonction
        @self.celery_module.app.task()
        def add(a, b):
            return a + b

        assert add(2, 3) == 5

    def test_mock_celery_class_instantiable(self):
        from celery import MockCelery
        instance = MockCelery()
        assert instance is not None

    def test_task_decorator_no_args(self):
        @self.celery_module.app.task()
        def no_args_task():
            return "no args"

        assert callable(no_args_task)


class TestMockStructlog:
    """Tests pour le module structlog.py (mock de développement)"""

    def setup_method(self):
        import structlog as structlog_module
        self.structlog_module = structlog_module

    def test_get_logger_returns_logger(self):
        logger = self.structlog_module.get_logger()
        assert logger is not None

    def test_logger_info_callable(self):
        logger = self.structlog_module.get_logger()
        # Ne doit pas lever d'exception
        logger.info("test message")

    def test_logger_warning_callable(self):
        logger = self.structlog_module.get_logger()
        logger.warning("test warning")

    def test_logger_error_callable(self):
        logger = self.structlog_module.get_logger()
        logger.error("test error")

    def test_logger_debug_callable(self):
        logger = self.structlog_module.get_logger()
        logger.debug("test debug")

    def test_logger_bind_returns_self(self):
        logger = self.structlog_module.get_logger()
        bound = logger.bind(key="value", other="data")
        assert bound is logger

    def test_logger_bind_chaining(self):
        logger = self.structlog_module.get_logger()
        # Chaîner bind + info ne doit pas lever
        logger.bind(request_id="123").info("chained log")

    def test_mock_logger_class_instantiable(self):
        from structlog import MockLogger
        instance = MockLogger()
        assert instance is not None


class TestMockSentrySdk:
    """Tests pour le module sentry_sdk.py (mock de développement)"""

    def setup_method(self):
        import sentry_sdk as sentry_module
        self.sentry_module = sentry_module

    def test_init_callable(self):
        # Ne doit pas lever d'exception
        self.sentry_module.init()

    def test_init_with_dsn(self):
        self.sentry_module.init(dsn="https://fake@sentry.io/123")

    def test_init_with_kwargs(self):
        self.sentry_module.init(
            dsn="https://fake@sentry.io/123",
            traces_sample_rate=1.0,
            environment="test"
        )


class TestMockRedisClient:
    """Tests pour le module redis_client.py (mock de développement)"""

    def setup_method(self):
        import redis_client as redis_module
        self.redis_module = redis_module

    def test_redis_instance_exists(self):
        assert self.redis_module.redis is not None

    def test_ping_returns_true(self):
        assert self.redis_module.redis.ping() is True

    def test_set_and_get(self):
        self.redis_module.redis.set("test_key", "test_value")
        result = self.redis_module.redis.get("test_key")
        assert result == "test_value"

    def test_get_missing_key_returns_none(self):
        result = self.redis_module.redis.get("nonexistent_key_xyz")
        assert result is None

    def test_from_url_returns_self(self):
        result = self.redis_module.redis.from_url("redis://localhost:6379")
        assert result is self.redis_module.redis

    def test_from_url_with_decode_responses(self):
        result = self.redis_module.redis.from_url(
            "redis://localhost:6379", decode_responses=True
        )
        assert result is not None

    def test_store_is_dict(self):
        assert isinstance(self.redis_module.redis.store, dict)

    def test_mock_redis_class_instantiable(self):
        from redis_client import MockRedis
        instance = MockRedis()
        assert instance is not None
        assert instance.ping() is True


class TestMockEmailValidator:
    """Tests pour le module email_validator.py (mock de développement)"""

    def setup_method(self):
        import email_validator as email_module
        self.email_module = email_module

    def test_validate_email_returns_dict(self):
        result = self.email_module.validate_email("test@example.com")
        assert isinstance(result, dict)

    def test_validate_email_contains_email_key(self):
        result = self.email_module.validate_email("user@domain.com")
        assert "email" in result
        assert result["email"] == "user@domain.com"

    def test_validate_email_contains_valid_key(self):
        result = self.email_module.validate_email("test@test.org")
        assert "valid" in result
        assert result["valid"] is True

    def test_validate_email_any_string(self):
        # Le mock accepte n'importe quelle chaîne
        result = self.email_module.validate_email("not-an-email")
        assert result["valid"] is True
