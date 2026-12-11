from datetime import datetime
from typing import Any, Dict, List, Optional, TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import DateTime
from sqlalchemy import Enum as SQLEnum
from sqlalchemy import ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.schemas.osint import ScanStatus, ScanType

if TYPE_CHECKING:
    from app.models.asset import Asset
    from app.models.organization import Organization


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=uuid4
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )
    asset_id: Mapped[Optional[UUID]] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("assets.id"), nullable=True, index=True
    )

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    scan_types: Mapped[List[ScanType]] = mapped_column(
        ARRAY(SQLEnum(ScanType)), nullable=False
    )
    targets: Mapped[List[str]] = mapped_column(ARRAY(String), nullable=False)
    options: Mapped[Dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    status: Mapped[ScanStatus] = mapped_column(
        SQLEnum(ScanStatus), default=ScanStatus.PENDING, nullable=False, index=True
    )
    progress: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    results: Mapped[Dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    started_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.utcnow, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.utcnow,
        onupdate=datetime.utcnow,
        nullable=False,
    )

    # Relationships
    organization: Mapped["Organization"] = relationship(
        "Organization", back_populates="scans"
    )
    asset: Mapped[Optional["Asset"]] = relationship("Asset", back_populates="scans")

    __table_args__ = (
        Index("ix_scans_org_status", "organization_id", "status"),
        Index("ix_scans_asset", "asset_id"),
    )

    def __repr__(self):
        return f"<Scan(id={self.id}, name={self.name}, status={self.status})>"
