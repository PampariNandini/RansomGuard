import signal
import threading

from app.core.logger import app_logger
from app.core.runtime import RansomGuardRuntime


def main():
    runtime = RansomGuardRuntime()
    shutdown_event = threading.Event()

    def request_shutdown(signum, frame):
        app_logger.info("Shutdown requested")
        shutdown_event.set()

    signal.signal(signal.SIGINT, request_shutdown)
    signal.signal(signal.SIGTERM, request_shutdown)

    try:
        runtime.start()
        app_logger.info("Monitoring sandbox. Press Ctrl+C to stop.")
        shutdown_event.wait()
    finally:
        runtime.stop()


if __name__ == "__main__":
    main()
