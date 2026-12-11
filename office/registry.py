"""Office record of every license issued (SQLAlchemy + SQLite)."""
import json
from datetime import datetime
from pathlib import Path

from sqlalchemy import String, Text, create_engine, func, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column

from common.crypto_utils import sha256_hex
from common.license_format import License


class Base(DeclarativeBase):
    pass


class IssuedLicense(Base):
    __tablename__ = "issued_licenses"
    id: Mapped[int] = mapped_column(primary_key=True)
    license_id: Mapped[str] = mapped_column(String(40), unique=True)
    request_id: Mapped[str] = mapped_column(String(40))
    customer: Mapped[str] = mapped_column(String(200), index=True)
    machine: Mapped[str] = mapped_column(String(64), index=True)   # anchor hash
    seq: Mapped[int]
    features: Mapped[str] = mapped_column(Text)                    # JSON list
    issued_at: Mapped[datetime]
    expires_at: Mapped[datetime]
    token_sha256: Mapped[str] = mapped_column(String(64))


class AuditReview(Base):
    """One reviewed audit report per renewal: lets the office detect a log reset between reviews."""
    __tablename__ = "audit_reviews"
    id: Mapped[int] = mapped_column(primary_key=True)
    license_id: Mapped[str] = mapped_column(String(40))
    machine: Mapped[str] = mapped_column(String(64), index=True)
    head: Mapped[str] = mapped_column(String(64))
    entries: Mapped[int]
    findings: Mapped[str] = mapped_column(Text)                    # JSON list
    reviewed_at: Mapped[datetime]


class Registry:
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(f"sqlite:///{db_path}")
        Base.metadata.create_all(self.engine)

    def next_seq(self, machine: str) -> int:
        with Session(self.engine) as db:
            current = db.scalar(select(func.max(IssuedLicense.seq))
                                .where(IssuedLicense.machine == machine))
        return (current or 0) + 1

    def record(self, lic: License, token: str, request_id: str) -> None:
        with Session(self.engine) as db:
            db.add(IssuedLicense(
                license_id=lic.license_id, request_id=request_id, customer=lic.customer,
                machine=lic.binding.components[lic.binding.anchor], seq=lic.seq,
                features=json.dumps(lic.features), issued_at=lic.issued_at,
                expires_at=lic.expires_at, token_sha256=sha256_hex(token.encode())))
            db.commit()

    def all(self) -> list[IssuedLicense]:
        with Session(self.engine) as db:
            return list(db.scalars(select(IssuedLicense).order_by(IssuedLicense.id)))

    def find(self, license_id: str) -> IssuedLicense | None:
        with Session(self.engine) as db:
            return db.scalar(select(IssuedLicense).where(IssuedLicense.license_id == license_id))

    def last_review_head(self, machine: str) -> str | None:
        with Session(self.engine) as db:
            return db.scalar(select(AuditReview.head).where(AuditReview.machine == machine)
                             .order_by(AuditReview.id.desc()).limit(1))

    def record_review(self, license_id: str, machine: str, head: str, entries: int,
                      findings: list[str], when: datetime) -> None:
        with Session(self.engine) as db:
            db.add(AuditReview(license_id=license_id, machine=machine, head=head, entries=entries,
                               findings=json.dumps(findings), reviewed_at=when))
            db.commit()
