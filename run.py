from __future__ import annotations

import argparse
import os
from pathlib import Path

import uvicorn

from app.config import load_config


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the Network Stats FastAPI server.")
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="Path to the YAML configuration file.",
    )
    args = parser.parse_args()

    config_path = Path(args.config).resolve()
    os.environ["NETSTATS_CONFIG"] = str(config_path)
    config = load_config(config_path)

    uvicorn.run(
        "app.main:app",
        host=config.server.host,
        port=config.server.port,
        reload=False,
        log_level=config.logging.level.lower(),
    )


if __name__ == "__main__":
    main()
