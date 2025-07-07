# Mock Celery pour développement

class MockCelery:
    def task(self, *args, **kwargs):
        def decorator(func):
            return func
        return decorator

app = MockCelery() 