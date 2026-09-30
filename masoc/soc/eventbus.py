"""In-process pub/sub for live trace streaming (T-DASH-1 web trace). Thread-safe, stdlib only.

Publishers (the pipeline observer, the eval runner, or a POST /publish handler) call
`publish(event)`; each SSE client `subscribe()`s a queue that receives every subsequent
event, seeded with a little recent history so a late-joining browser sees context.
"""
from __future__ import annotations

import queue
import threading
from collections import deque
from typing import Any


class EventBus:
    def __init__(self, history: int = 100, client_maxsize: int = 5000) -> None:
        self._subs: list[queue.Queue] = []
        self._lock = threading.Lock()
        self._history: deque[dict] = deque(maxlen=history)
        self._client_maxsize = client_maxsize

    def publish(self, event: dict[str, Any]) -> None:
        with self._lock:
            self._history.append(event)
            for q in list(self._subs):
                try:
                    q.put_nowait(event)
                except queue.Full:
                    pass                       # a slow client just drops events

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=self._client_maxsize)
        with self._lock:
            for e in list(self._history):      # seed with recent context
                try:
                    q.put_nowait(e)
                except queue.Full:
                    break
            self._subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subs:
                self._subs.remove(q)

    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subs)
