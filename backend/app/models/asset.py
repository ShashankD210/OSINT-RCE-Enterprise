from datetime import datetime
from typing import Any, Dict, List, Optional, TYPE_CHECKING
from uuid import UUID, uuid4

from sqlalchemy import Boolean, Column, DateTime
from sqlalchemy import Enum as SQLEnum
from sqlalchemy import Float, ForeignKey, Index, String, Table, Text
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.schemas.assets import AssetCriticality, AssetStatus, AssetType

if TYPE_CHECKING:
    from app.models.organization import Organization
    from app.models.scan import Scan
    from app.models.vulnerability import Vulnerability

vulnerability_assets = Table(
    "vulnerability_assets",
    Base.metadata,
    Column(
        "vulnerability_id",
        PG_UUID(as_uuid=True),
        ForeignKey("vulnerabilities.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "asset_id",
        PG_UUID(as_uuid=True),
        ForeignKey("assets.id", ondelete="CASCADE"),
        primary_key=True,
    ),
    Column(
        "detected_at", DateTime(timezone=True), default=datetime.utcnow, nullable=False
    ),
    Column("confirmed", Boolean, nullable=False, default=False),
    Column("evidence", JSONB, default=dict),
)


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), primary_key=True, default=uuid4
    )
    organization_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )
    parent_id: Mapped[Optional[UUID]] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("assets.id"), nullable=True, index=True
    )

    name: Mapped[str] = mapped_column(String(255), nullable=False)
    type: Mapped[AssetType] = mapped_column(
        SQLEnum(AssetType), nullable=False, index=True
    )
    value: Mapped[str] = mapped_column(String(500), nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tags: Mapped[List[str]] = mapped_column(ARRAY(String), default=list, nullable=False)
    criticality: Mapped[AssetCriticality] = mapped_column(
        SQLEnum(AssetCriticality), default=AssetCriticality.MEDIUM, nullable=False
    )
    status: Mapped[AssetStatus] = mapped_column(
        SQLEnum(AssetStatus), default=AssetStatus.UNKNOWN, nullable=False
    )
    asset_metadata: Mapped[Dict[str, Any]] = mapped_column(
        JSONB, default=dict, nullable=False
    )

    discovered_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.utcnow, nullable=False
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.utcnow, nullable=False
    )
    last_scanned: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    scan_status: Mapped[str] = mapped_column(
        String(50), default="pending", nullable=False
    )
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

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
        "Organization", back_populates="assets"
    )
    parent: Mapped[Optional["Asset"]] = relationship(
        "Asset", remote_side=[id], backref="children"
    )
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(
        "Vulnerability", secondary=vulnerability_assets, back_populates="assets"
    )
    scans: Mapped[List["Scan"]] = relationship(
        "Scan", back_populates="asset", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_assets_org_type", "organization_id", "type"),
        Index("ix_assets_org_status", "organization_id", "status"),
        Index("ix_assets_org_criticality", "organization_id", "criticality"),
        Index("ix_assets_value_type", "value", "type"),
    )

    def __repr__(self):
        return f"<Asset(id={self.id}, name={self.name}, type={self.type}, value={self.value})>"

    @property
    def metadata(self) -> Dict[str, Any]:
        return self.asset_metadata
