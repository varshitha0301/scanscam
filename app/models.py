from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, JSON, String, Text, create_engine, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


class Base(DeclarativeBase):
    pass


class Analysis(Base):
    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )
    analysis_type: Mapped[str] = mapped_column(String(12), nullable=False, index=True)
    subject: Mapped[str] = mapped_column(String(240), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    score: Mapped[int] = mapped_column(Integer, nullable=False)
    verdict: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    findings: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    iocs: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    attack_techniques: Mapped[list] = mapped_column(JSON, nullable=False, default=list)


class Database:
    def __init__(self, url):
        options = {"check_same_thread": False} if url.startswith("sqlite") else {}
        self.engine = create_engine(url, connect_args=options, future=True)
        self.session_factory = sessionmaker(self.engine, expire_on_commit=False)

    def session(self):
        return self.session_factory()


def init_database(url, seed=False, sample_dir=None):
    database = Database(url)
    Base.metadata.create_all(database.engine)
    if seed:
        seed_samples(database, sample_dir)
    return database


def seed_samples(database, sample_dir):
    if not sample_dir or not sample_dir.exists():
        return
    with database.session() as session:
        if session.scalar(select(Analysis.id).limit(1)) is not None:
            return
        from .service import analyze_content

        for path in sorted(sample_dir.glob("*.txt")):
            content = path.read_text(encoding="utf-8")
            kind = "email"
            result = analyze_content(kind, content)
            session.add(
                Analysis(
                    analysis_type=kind,
                    subject=path.stem.replace("-", " ").title(),
                    content=content,
                    score=result["score"],
                    verdict=result["verdict"],
                    findings=result["findings"],
                    iocs=result["iocs"],
                    attack_techniques=result["attack_techniques"],
                )
            )
        session.commit()
