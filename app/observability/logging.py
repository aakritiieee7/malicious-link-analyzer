import json
import logging
import os
import random
import sys
import time
import uuid
from typing import Any, Dict

from flask import g, request


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data: Dict[str, Any] = {
            "ts": time.time(),
            "level": record.levelname,
            "message": record.getMessage(),
            "logger": record.name,
        }
        if hasattr(g, "request_id"):
            data["request_id"] = g.request_id
        if request:
            try:
                data["path"] = request.path
                data["ip"] = request.headers.get("X-Forwarded-For", request.remote_addr)
                data["method"] = request.method
            except Exception:
                pass
        return json.dumps(data, ensure_ascii=False)


def setup_json_logging(sample_rate: float = 1.0) -> logging.Logger:
    logger = logging.getLogger("app")
    logger.setLevel(logging.INFO)
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(JsonFormatter())
    logger.handlers = [handler]

    # Simple sampling wrapper
    class SamplingLogger:
        def __init__(self, inner: logging.Logger, rate: float) -> None:
            self.inner = inner
            self.rate = max(0.0, min(1.0, rate))
        def info(self, msg: str, *args, **kwargs):
            if random.random() <= self.rate:
                self.inner.info(msg, *args, **kwargs)
        def warning(self, msg: str, *args, **kwargs):
            if random.random() <= self.rate:
                self.inner.warning(msg, *args, **kwargs)
        def error(self, msg: str, *args, **kwargs):
            self.inner.error(msg, *args, **kwargs)
        def exception(self, msg: str, *args, **kwargs):
            self.inner.exception(msg, *args, **kwargs)

    return SamplingLogger(logger, sample_rate)  # type: ignore


def assign_request_id():
    g.request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
