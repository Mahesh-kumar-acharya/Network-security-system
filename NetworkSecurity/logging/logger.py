import logging
import json
import os
from datetime import datetime, timezone

LOG_FILE = f"{datetime.now().strftime('%Y-%m-%d_%H-%M-%S')}.log"

logs_path = os.path.join(os.getcwd(), "logs", LOG_FILE)
LOG_FILE_PATH = os.path.join(logs_path, LOG_FILE)
os.makedirs(os.path.dirname(LOG_FILE_PATH), exist_ok=True)

# Structured (JSON) logging when PHISHGUARD_LOG_FORMAT=json, human-readable otherwise.
# Always log to file; mirror to stdout so container runtimes can collect it.
LOG_FORMAT = os.getenv("PHISHGUARD_LOG_FORMAT", "text")


class JsonFormatter(logging.Formatter):
    def format(self, record):
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload)


handler = logging.FileHandler(LOG_FILE_PATH, encoding="utf-8")
handler.setFormatter(JsonFormatter() if LOG_FORMAT == "json" else logging.Formatter(
    "[ %(asctime)s ] %(levelname)s - %(message)s"))

stdout_handler = logging.StreamHandler()
stdout_handler.setFormatter(handler.formatter)

logging.basicConfig(
    level=logging.INFO,
    handlers=[handler, stdout_handler],
    force=True,
)
