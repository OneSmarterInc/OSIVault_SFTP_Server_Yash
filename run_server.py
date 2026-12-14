#!/usr/bin/env python3
"""
OSI Secure SFTP Vault — Main Server Launcher
Starts both the Async SFTP Daemon and the FastAPI Super Admin & Onboarding Web Portal.
"""

import os
import json
from osi_sftp import SFTPServer

def load_config():
    config_path = os.path.join(os.path.dirname(__file__), "config.json")
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"[!] Warning: Failed to parse config.json ({e}), using defaults.")
    return {
        "server": {"host": "0.0.0.0", "sftp_port": 2222, "web_port": 8081},
        "storage": {"vault_dir": "./storage/vault", "db_file": "./storage/vault_master.db"}
    }

def main():
    cfg = load_config()
    server_cfg = cfg.get("server", {})
    storage_cfg = cfg.get("storage", {})

    # Support 12-factor cloud deployment: environment variables override config.json
    host = os.environ.get("OSI_HOST", server_cfg.get("host", "0.0.0.0"))
    sftp_port = int(os.environ.get("OSI_SFTP_PORT", server_cfg.get("sftp_port", 2222)))
    web_port = int(os.environ.get("OSI_WEB_PORT", server_cfg.get("web_port", 8081)))

    default_storage = os.path.join(os.path.dirname(os.path.abspath(__file__)), "storage")
    cfg_db = storage_cfg.get("db_file")
    cfg_pg = (storage_cfg.get("database_url") or "").strip()
    env_storage = os.environ.get("OSI_STORAGE_DIR")
    storage_dir = os.path.abspath(env_storage) if env_storage else default_storage

    database_url = os.environ.get("OSI_DATABASE_URL", cfg_pg).strip() or None
    db_file = None
    if not database_url:
        if os.environ.get("OSI_DB_PATH"):
            db_file = os.path.abspath(os.environ["OSI_DB_PATH"])
        elif env_storage:
            db_file = os.path.join(storage_dir, "vault_master.db")
        else:
            db_file = os.path.abspath(cfg_db) if cfg_db else os.path.join(storage_dir, "vault_master.db")

    server = SFTPServer(
        host=host,
        sftp_port=sftp_port,
        web_port=web_port,
        storage_dir=storage_dir,
        db_path=db_file,
        database_url=database_url,
    )

    server.run()

if __name__ == "__main__":
    main()
