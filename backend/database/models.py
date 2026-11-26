from sqlalchemy import Integer, String, DateTime, func, Boolean, ForeignKey, Text
from sqlalchemy.orm import relationship, Mapped, mapped_column
from database.db import Base

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[str] = mapped_column(DateTime(timezone=True), server_default=func.now())

    scans = relationship("Scan", back_populates="owner", cascade="all, delete-orphan")

class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_url: Mapped[str] = mapped_column(Text, index=True, nullable=False)
    mode: Mapped[str] = mapped_column(String(16), default="normal")   # normal|deep
    progress: Mapped[int] = mapped_column(Integer, default=0)         # 0..100
    status: Mapped[str] = mapped_column(String(16), default="queued") # queued|running|stopped|done|error
    # Test Configuration: selected categories ("security,performance,load,infra"); NULL = a legacy Normal/Deep scan
    categories: Mapped[str | None] = mapped_column(String(64), nullable=True)
    options: Mapped[str | None] = mapped_column(Text, nullable=True)  # JSON: load-test limits used
    created_at: Mapped[str] = mapped_column(DateTime(timezone=True), server_default=func.now())
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))

    owner = relationship("User", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")

class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    vuln_type: Mapped[str] = mapped_column(String(64), index=True)   # e.g., XSS, SQLi
    severity: Mapped[str] = mapped_column(String(16))                # info|low|medium|high|critical
    proof_url: Mapped[str] = mapped_column(Text)                     # exploitable URL
    payload: Mapped[str] = mapped_column(Text)                       # payload string used
    evidence: Mapped[str] = mapped_column(Text, default="")          # reflection/error snippets
    category: Mapped[str | None] = mapped_column(String(24), nullable=True, index=True)  # security|performance|load|infra
    confidence: Mapped[str | None] = mapped_column(String(12), nullable=True)            # confirmed|potential|info
    created_at: Mapped[str] = mapped_column(DateTime(timezone=True), server_default=func.now())

    scan = relationship("Scan", back_populates="findings")
