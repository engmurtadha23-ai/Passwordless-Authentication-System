import threading
import time


class RateLimiter:
    """يحدد عدد المحاولات المسموحة خلال فترة زمنية (محفوظ بالذاكرة)."""

    def __init__(self, max_attempts, window_seconds):
        self.max_attempts = max_attempts
        self.window = window_seconds
        self._attempts = {}
        self._lock = threading.Lock()

    def _recent(self, key, now):
        recent = [t for t in self._attempts.get(key, []) if now - t < self.window]
        if recent:
            self._attempts[key] = recent
        else:
            self._attempts.pop(key, None)
        return recent

    def is_blocked(self, key):
        with self._lock:
            return len(self._recent(key, time.time())) >= self.max_attempts

    def retry_after(self, key):
        """كم ثانية باقية حتى ينفك الحظر (0 لو مو محظور)."""
        with self._lock:
            now = time.time()
            recent = self._recent(key, now)
            if len(recent) < self.max_attempts:
                return 0
            oldest_blocking = recent[len(recent) - self.max_attempts]
            return int(self.window - (now - oldest_blocking)) + 1

    def record(self, key):
        with self._lock:
            self._attempts.setdefault(key, []).append(time.time())

    def reset(self, key):
        with self._lock:
            self._attempts.pop(key, None)
