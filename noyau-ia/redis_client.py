# Module mock pour Redis

class MockRedis:
    def __init__(self):
        self.store = {}
    def get(self, key):
        return self.store.get(key)
    def set(self, key, value):
        self.store[key] = value
    def ping(self):
        return True
    def from_url(self, url, decode_responses=True):
        return self

redis = MockRedis() 