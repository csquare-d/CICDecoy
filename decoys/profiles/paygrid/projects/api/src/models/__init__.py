"""SQLAlchemy ORM models for PayGrid."""

import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    Numeric,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, relationship


class Base(DeclarativeBase):
    pass


# ---- enums ----


class TransactionStatus(str, enum.Enum):
    pending = "pending"
    processing = "processing"
    completed = "completed"
    failed = "failed"
    refunded = "refunded"
    partially_refunded = "partially_refunded"
    cancelled = "cancelled"


class MerchantStatus(str, enum.Enum):
    active = "active"
    onboarding = "onboarding"
    suspended = "suspended"
    closed = "closed"


class PaymentMethodType(str, enum.Enum):
    card = "card"
    bank_account = "bank_account"
    # TODO(mrodriguez): add support for crypto wallets -- GRID-389
    # crypto = "crypto"


# ---- models ----


class Merchant(Base):
    __tablename__ = "merchants"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False)
    email = Column(String(255), nullable=False, unique=True)
    stripe_account_id = Column(String(255), nullable=True)
    plaid_item_id = Column(String(255), nullable=True)
    status = Column(Enum(MerchantStatus), default=MerchantStatus.onboarding, nullable=False)
    business_type = Column(String(100), nullable=True)
    website = Column(String(500), nullable=True)
    metadata_ = Column("metadata", JSONB, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    transactions = relationship("Transaction", back_populates="merchant", lazy="selectin")
    api_keys = relationship("APIKey", back_populates="merchant", lazy="selectin")
    payment_methods = relationship("PaymentMethod", back_populates="merchant", lazy="selectin")

    __table_args__ = (
        Index("ix_merchants_stripe_account", "stripe_account_id"),
        Index("ix_merchants_status", "status"),
    )


class Transaction(Base):
    __tablename__ = "transactions"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    merchant_id = Column(UUID(as_uuid=True), ForeignKey("merchants.id"), nullable=False)
    amount_cents = Column(Integer, nullable=False)
    currency = Column(String(3), default="usd", nullable=False)
    status = Column(Enum(TransactionStatus), default=TransactionStatus.pending, nullable=False)
    description = Column(String(500), nullable=True)
    stripe_payment_intent_id = Column(String(255), nullable=True)
    stripe_charge_id = Column(String(255), nullable=True)
    payment_method_id = Column(UUID(as_uuid=True), ForeignKey("payment_methods.id"), nullable=True)
    settlement_batch_id = Column(UUID(as_uuid=True), ForeignKey("settlement_batches.id"), nullable=True)
    failure_code = Column(String(100), nullable=True)
    failure_message = Column(Text, nullable=True)
    metadata_ = Column("metadata", JSONB, default=dict)
    idempotency_key = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    merchant = relationship("Merchant", back_populates="transactions")

    __table_args__ = (
        Index("ix_transactions_merchant_created", "merchant_id", "created_at"),
        Index("ix_transactions_status", "status"),
        Index("ix_transactions_stripe_pi", "stripe_payment_intent_id"),
        UniqueConstraint("idempotency_key", name="uq_transactions_idempotency"),
    )


class PaymentMethod(Base):
    __tablename__ = "payment_methods"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    merchant_id = Column(UUID(as_uuid=True), ForeignKey("merchants.id"), nullable=False)
    type = Column(Enum(PaymentMethodType), nullable=False)
    stripe_payment_method_id = Column(String(255), nullable=True)
    last_four = Column(String(4), nullable=True)
    brand = Column(String(50), nullable=True)  # visa, mastercard, etc.
    is_default = Column(Boolean, default=False)
    metadata_ = Column("metadata", JSONB, default=dict)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    merchant = relationship("Merchant", back_populates="payment_methods")


class BankAccount(Base):
    __tablename__ = "bank_accounts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    merchant_id = Column(UUID(as_uuid=True), ForeignKey("merchants.id"), nullable=False)
    plaid_account_id = Column(String(255), nullable=True)
    account_name = Column(String(255), nullable=True)
    institution_name = Column(String(255), nullable=True)
    account_type = Column(String(50), nullable=True)  # checking, savings
    # we store a masked version only -- full routing/account via Plaid token
    mask = Column(String(4), nullable=True)
    is_verified = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class WebhookEvent(Base):
    __tablename__ = "webhook_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    merchant_id = Column(UUID(as_uuid=True), ForeignKey("merchants.id"), nullable=False)
    event_type = Column(String(100), nullable=False)
    payload = Column(JSONB, nullable=False)
    url = Column(String(2048), nullable=False)
    status = Column(String(50), default="pending")  # pending, delivered, failed
    attempts = Column(Integer, default=0)
    last_attempt_at = Column(DateTime, nullable=True)
    response_status_code = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (
        Index("ix_webhook_events_merchant_type", "merchant_id", "event_type"),
        Index("ix_webhook_events_status", "status"),
    )


class SettlementBatch(Base):
    __tablename__ = "settlement_batches"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    merchant_id = Column(UUID(as_uuid=True), ForeignKey("merchants.id"), nullable=False)
    total_amount_cents = Column(Integer, nullable=False)
    transaction_count = Column(Integer, nullable=False)
    currency = Column(String(3), default="usd")
    status = Column(String(50), default="pending")  # pending, processing, settled, failed
    stripe_transfer_id = Column(String(255), nullable=True)
    settled_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    __table_args__ = (Index("ix_settlement_batches_merchant", "merchant_id"),)


class APIKey(Base):
    __tablename__ = "api_keys"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    merchant_id = Column(UUID(as_uuid=True), ForeignKey("merchants.id"), nullable=False)
    key_hash = Column(String(128), nullable=False, unique=True)
    prefix = Column(String(12), nullable=False)  # e.g. "pk_live_abc1" for display
    name = Column(String(255), nullable=True)
    is_active = Column(Boolean, default=True)
    last_used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    revoked_at = Column(DateTime, nullable=True)

    merchant = relationship("Merchant", back_populates="api_keys")

    __table_args__ = (
        Index("ix_api_keys_key_hash", "key_hash"),
        Index("ix_api_keys_prefix", "prefix"),
    )
