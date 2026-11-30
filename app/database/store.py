from pathlib import Path

from sqlalchemy import JSON, ForeignKey, Integer, String, create_engine, event, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column


class Base(DeclarativeBase):
    pass


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    created_at: Mapped[str] = mapped_column(index=True)
    mode: Mapped[str]
    info: Mapped[dict] = mapped_column(JSON)
    summary: Mapped[dict] = mapped_column(JSON)


class Finding(Base):
    __tablename__ = "findings"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), primary_key=True)
    position: Mapped[int] = mapped_column(primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON)


class Execution(Base):
    __tablename__ = "rule_executions"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id"), primary_key=True)
    rule_id: Mapped[str] = mapped_column(primary_key=True)
    evaluations: Mapped[int] = mapped_column(Integer)


class Store:
    def __init__(self, url):
        database = make_url(url).database
        if database and database != ":memory:":
            Path(database).parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 15})

        @event.listens_for(self.engine, "connect")
        def configure(db, _):
            db.execute("PRAGMA foreign_keys=ON")

        Base.metadata.create_all(self.engine)

    def save(self, result):
        known = {"id", "created_at", "mode", "findings", "rules_executed", "summary"}
        info = {k: v for k, v in result.items() if k not in known}
        with Session(self.engine) as session, session.begin():
            session.add(
                Scan(
                    id=result["id"],
                    created_at=result["created_at"],
                    mode=result["mode"],
                    info=info,
                    summary=result["summary"],
                )
            )
            session.flush()
            session.add_all(
                Finding(scan_id=result["id"], position=i, payload=f) for i, f in enumerate(result["findings"])
            )
            session.add_all(
                Execution(scan_id=result["id"], rule_id=k, evaluations=v)
                for k, v in result["rules_executed"].items()
            )
        return result

    def get(self, scan_id):
        with Session(self.engine) as session:
            row = session.get(Scan, scan_id)
            if row is None:
                return None
            findings = session.scalars(
                select(Finding.payload).where(Finding.scan_id == scan_id).order_by(Finding.position)
            )
            executions = session.execute(
                select(Execution.rule_id, Execution.evaluations).where(Execution.scan_id == scan_id)
            )
            return dict(
                id=row.id,
                created_at=row.created_at,
                mode=row.mode,
                **row.info,
                summary=row.summary,
                findings=list(findings),
                rules_executed=dict(executions.all()),
            )

    def history(self, limit=50, offset=0):
        with Session(self.engine) as session:
            rows = session.scalars(
                select(Scan).order_by(Scan.created_at.desc(), Scan.id.desc()).offset(offset).limit(limit)
            )
            return [
                dict(
                    id=r.id,
                    created_at=r.created_at,
                    mode=r.mode,
                    total=r.summary["total"],
                    risk_score=r.summary["risk_score"],
                    files=len(r.info["files"]),
                    diagnostics=len(r.info["diagnostics"]),
                )
                for r in rows
            ]
