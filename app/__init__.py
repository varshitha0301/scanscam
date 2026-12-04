import os
import fcntl
from pathlib import Path

from flask import Flask

from .models import init_database
from .routes import register_routes


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SESSION_SECRET", "phishlens-local-session"),
        DATABASE_URL=os.environ.get(
            "PHISHLENS_DATABASE_URL",
            f"sqlite:///{Path(app.instance_path) / 'phishlens.db'}",
        ),
        # Allow a little room for request framing; validate the submitted field at exactly 100 KB.
        MAX_CONTENT_LENGTH=110 * 1024,
        JSON_SORT_KEYS=False,
    )
    if test_config:
        app.config.update(test_config)

    app.extensions["phishlens_db"] = None
    try:
        Path(app.instance_path).mkdir(parents=True, exist_ok=True)
        lock_path = Path(app.instance_path) / ".database-init.lock"
        with lock_path.open("a", encoding="utf-8") as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                app.extensions["phishlens_db"] = init_database(
                    app.config["DATABASE_URL"],
                    seed=not app.config.get("TESTING", False),
                    sample_dir=Path(app.root_path).parent / "sample_data",
                )
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
    except Exception:
        app.logger.exception(
            "PhishLens database initialization failed; continuing without history storage"
        )
    register_routes(app)
    return app
