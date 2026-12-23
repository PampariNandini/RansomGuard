from loguru import logger

from app.core.config import CONFIG, PROJECT_ROOT

log_settings = CONFIG["logging"]
log_file = PROJECT_ROOT / log_settings["file"]
log_file.parent.mkdir(parents=True, exist_ok=True)

logger.remove()
logger.add(
    str(log_file),
    level=log_settings["level"],
    rotation=log_settings["rotation"],
    retention=log_settings["retention"],
    encoding="utf-8",
    enqueue=True,
)
logger.add(lambda message: print(message, end=""), level=log_settings["level"])

app_logger = logger
