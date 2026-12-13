"""Offline, copy-only migration from the combined Bridge SQLite database."""

import argparse
import os
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

TABLES = (
    "scheduled_tasks",
    "schedule_runs",
    "playbooks",
    "playbook_versions",
    "playbook_runs",
    "playbook_step_logs",
    "playbook_approvals",
    "alerts",
    "incidents",
    "incident_artifacts",
    "incident_timeline",
    "incident_links",
    "incident_lookup_tables",
    "incident_automation_rules",
    "incident_tasks",
)


def migrate(source: Path, target_dir: Path):
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / "business.db"
    if target.exists():
        raise FileExistsError(f"拒绝覆盖 {target}")
    counts = {}
    with tempfile.TemporaryDirectory(dir=target_dir) as tmp:
        from backend.storage import BusinessStorage
        from backend.secops.incident_service import IncidentService

        store = BusinessStorage(tmp)
        IncidentService(store)
        with closing(sqlite3.connect(store.db_path, uri=True)) as db, db:
            db.execute(
                "ATTACH DATABASE ? AS legacy",
                (source.resolve(strict=True).as_uri() + "?mode=ro",),
            )
            db.execute("BEGIN")
            existing = {
                r[0]
                for r in db.execute(
                    "SELECT name FROM legacy.sqlite_master WHERE type='table'"
                )
            }
            missing = set(TABLES) - existing
            if missing:
                raise ValueError(f"旧库缺少业务表 {sorted(missing)}")
            if db.execute(
                "SELECT 1 FROM legacy.playbook_runs WHERE status IN ('queued','running','waiting_approval') LIMIT 1"
            ).fetchone():
                raise ValueError("请先在旧系统结束所有运行中或待审批的剧本")
            for table in TABLES:
                cols = [r[1] for r in db.execute(f"PRAGMA main.table_info({table})")]
                legacy = {
                    r[1] for r in db.execute(f"PRAGMA legacy.table_info({table})")
                }
                if legacy != set(cols):
                    raise ValueError(f"旧库 {table} 字段不匹配，请先核对版本")
                fields = ",".join(f'"{col}"' for col in cols)
                db.execute(f"DELETE FROM main.{table}")
                db.execute(
                    f"INSERT INTO main.{table} ({fields}) SELECT {fields} FROM legacy.{table}"
                )
                count = db.execute(f"SELECT COUNT(*) FROM main.{table}").fetchone()[0]
                if (
                    count
                    != db.execute(f"SELECT COUNT(*) FROM legacy.{table}").fetchone()[0]
                ):
                    raise ValueError(f"{table} 行数不一致")
                counts[table] = count
            if db.execute("PRAGMA main.integrity_check").fetchall() != [("ok",)]:
                raise ValueError("业务库完整性检查失败")
        os.link(store.db_path, target)
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--target-dir", required=True, type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    print(migrate(args.source, args.target_dir))
