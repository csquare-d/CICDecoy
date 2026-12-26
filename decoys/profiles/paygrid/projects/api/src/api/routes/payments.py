"""Payment endpoints."""

import logging
from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from src.db import get_session
from src.models import Transaction, TransactionStatus
from src.payments.processor import PaymentError, PaymentProcessor

logger = logging.getLogger(__name__)
router = APIRouter()


# -- request / response schemas --


class CreatePaymentRequest(BaseModel):
    amount_cents: int = Field(..., gt=0, le=99_999_999, description="Amount in cents")
    currency: str = Field(default="usd", pattern="^[a-z]{3}$")
    merchant_id: UUID
    payment_method_id: UUID | None = None
    description: str | None = Field(None, max_length=500)
    metadata: dict | None = None
    idempotency_key: str | None = Field(None, max_length=255)


class PaymentResponse(BaseModel):
    id: UUID
    merchant_id: UUID
    amount_cents: int
    currency: str
    status: TransactionStatus
    description: str | None
    stripe_payment_intent_id: str | None
    failure_code: str | None
    failure_message: str | None
    created_at: datetime
    updated_at: datetime | None

    model_config = {"from_attributes": True}


class PaymentListResponse(BaseModel):
    data: list[PaymentResponse]
    total: int
    page: int
    page_size: int


class CancelPaymentResponse(BaseModel):
    id: UUID
    status: TransactionStatus
    cancelled_at: datetime


# -- endpoints --


@router.post("", response_model=PaymentResponse, status_code=status.HTTP_201_CREATED)
async def create_payment(
    body: CreatePaymentRequest,
    session: AsyncSession = Depends(get_session),
):
    """Create a new payment.

    Initiates a payment intent via Stripe and records the transaction.
    If an idempotency_key is provided and a matching transaction exists,
    returns the existing transaction instead of creating a duplicate.
    """
    processor = PaymentProcessor(session)

    # idempotency check
    if body.idempotency_key:
        existing = await processor.find_by_idempotency_key(body.idempotency_key)
        if existing:
            return existing

    try:
        txn = await processor.process_payment(
            merchant_id=body.merchant_id,
            amount_cents=body.amount_cents,
            currency=body.currency,
            payment_method_id=body.payment_method_id,
            description=body.description,
            metadata=body.metadata,
            idempotency_key=body.idempotency_key,
        )
    except PaymentError as exc:
        logger.warning("payment creation failed", extra={"error": str(exc), "merchant_id": str(body.merchant_id)})
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc))

    return txn


@router.get("/{payment_id}", response_model=PaymentResponse)
async def get_payment(
    payment_id: UUID,
    session: AsyncSession = Depends(get_session),
):
    """Retrieve a single payment by ID."""
    from sqlalchemy import select

    result = await session.execute(select(Transaction).where(Transaction.id == payment_id))
    txn = result.scalar_one_or_none()
    if not txn:
        raise HTTPException(status_code=404, detail="Payment not found")
    return txn


@router.get("", response_model=PaymentListResponse)
async def list_payments(
    merchant_id: UUID | None = None,
    status_filter: TransactionStatus | None = Query(None, alias="status"),
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    session: AsyncSession = Depends(get_session),
):
    """List payments with optional filters.

    TODO(aturner): add date range filter -- customers have been asking for it
    since October. tracked in GRID-478
    """
    from sqlalchemy import func, select

    query = select(Transaction)
    count_query = select(func.count(Transaction.id))

    if merchant_id:
        query = query.where(Transaction.merchant_id == merchant_id)
        count_query = count_query.where(Transaction.merchant_id == merchant_id)
    if status_filter:
        query = query.where(Transaction.status == status_filter)
        count_query = count_query.where(Transaction.status == status_filter)

    query = query.order_by(Transaction.created_at.desc())
    query = query.offset((page - 1) * page_size).limit(page_size)

    result = await session.execute(query)
    total_result = await session.execute(count_query)
    transactions = result.scalars().all()
    total = total_result.scalar()

    return PaymentListResponse(
        data=transactions,
        total=total,
        page=page,
        page_size=page_size,
    )


@router.post("/{payment_id}/cancel", response_model=CancelPaymentResponse)
async def cancel_payment(
    payment_id: UUID,
    session: AsyncSession = Depends(get_session),
):
    """Cancel a pending payment.

    Only payments in 'pending' or 'processing' status can be cancelled.
    Completed payments must be refunded instead.
    """
    from sqlalchemy import select

    result = await session.execute(select(Transaction).where(Transaction.id == payment_id))
    txn = result.scalar_one_or_none()
    if not txn:
        raise HTTPException(status_code=404, detail="Payment not found")

    if txn.status not in (TransactionStatus.pending, TransactionStatus.processing):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot cancel payment in '{txn.status.value}' status. Use refund for completed payments.",
        )

    processor = PaymentProcessor(session)
    try:
        await processor.cancel_payment(txn)
    except PaymentError as exc:
        raise HTTPException(status_code=500, detail=str(exc))

    return CancelPaymentResponse(
        id=txn.id,
        status=txn.status,
        cancelled_at=txn.updated_at,
    )
