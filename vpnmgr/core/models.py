"""SQLAlchemy ORM models for vpnmgr."""

from __future__ import annotations

from datetime import datetime, timezone
import enum
from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class AccountType(str, enum.Enum):
    SINGLE = "single"
    MULTI = "multi"


class UserStatus(str, enum.Enum):
    ACTIVE = "active"
    DISABLED = "disabled"
    EXPIRED = "expired"
    QUOTA_EXCEEDED = "quota_exceeded"


class ProtocolType(str, enum.Enum):
    OPENVPN = "openvpn"
    SHADOWSOCKS = "shadowsocks"
    VLESS = "vless"


class OvpnAuthMode(str, enum.Enum):
    CERT_AND_PASS = "cert_and_pass"
    PASS_ONLY = "pass_only"
    CERT_ONLY = "cert_only"


class Admin(Base):
    __tablename__ = "admins"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VPNUser(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    account_type: Mapped[AccountType] = mapped_column(
        Enum(AccountType), default=AccountType.SINGLE, nullable=False
    )
    max_connections: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    traffic_limit_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    traffic_used_bytes: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[UserStatus] = mapped_column(
        Enum(UserStatus), default=UserStatus.ACTIVE, nullable=False, index=True
    )
    sub_token: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    quota_warned: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expiry_warned: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    configs: Mapped[list["UserProtocolConfig"]] = relationship(
        back_populates="user", cascade="all, delete-orphan", lazy="selectin"
    )
    connections: Mapped[list["ConnectionLog"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )

    @property
    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) >= exp

    @property
    def is_quota_exceeded(self) -> bool:
        if self.traffic_limit_bytes <= 0:
            return False
        return self.traffic_used_bytes >= self.traffic_limit_bytes

    def can_connect(self) -> tuple[bool, str]:
        if self.status == UserStatus.DISABLED:
            return False, "account disabled"
        if self.is_expired or self.status == UserStatus.EXPIRED:
            return False, "account expired"
        if self.is_quota_exceeded or self.status == UserStatus.QUOTA_EXCEEDED:
            return False, "traffic quota exceeded"
        return True, "ok"


class UserProtocolConfig(Base):
    __tablename__ = "user_configs"
    __table_args__ = (UniqueConstraint("user_id", "protocol", name="uq_user_protocol"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    protocol: Mapped[ProtocolType] = mapped_column(Enum(ProtocolType), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # OpenVPN specific
    ovpn_auth_mode: Mapped[OvpnAuthMode | None] = mapped_column(
        Enum(OvpnAuthMode), nullable=True
    )
    ovpn_cert_cn: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # Shadowsocks specific
    ss_port: Mapped[int | None] = mapped_column(Integer, unique=True, nullable=True, index=True)
    ss_method: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ss_password: Mapped[str | None] = mapped_column(String(128), nullable=True)

    # VLESS Reality specific
    vless_uuid: Mapped[str | None] = mapped_column(String(64), nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    user: Mapped["VPNUser"] = relationship(back_populates="configs")


class ConnectionLog(Base):
    __tablename__ = "connection_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    protocol: Mapped[ProtocolType] = mapped_column(Enum(ProtocolType), nullable=False, index=True)
    session_key: Mapped[str] = mapped_column(String(128), default="", nullable=False, index=True)
    client_ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    virtual_ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    connected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    disconnected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    bytes_up: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    bytes_down: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    disconnect_reason: Mapped[str] = mapped_column(String(64), default="", nullable=False)

    user: Mapped["VPNUser"] = relationship(back_populates="connections")


class TrafficSnapshot(Base):
    __tablename__ = "traffic_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    protocol: Mapped[ProtocolType] = mapped_column(Enum(ProtocolType), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, index=True
    )
    bytes_up: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    bytes_down: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)


class AppSetting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )
