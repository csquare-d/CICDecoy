"""Core payment processing logic with Stripe integration."""

import logging
from datetime import datetime
from uuid import UUID

import stripe
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from src.config import settings
from src.models import Merchant, MerchantStatus, PaymentMethod, Transaction, TransactionStatus

logger = logging.getLogger(__name__)

stripe.api_key = settings.STRIPE_SECRET_KEY
stripe.api_version = settings.STRIPE_API_VERSION


class PaymentError(Exception):
    """Raised when a payment operation fails."""

    def __init__(self, message: str, code: str = "payment_error"):
        self.message = message
        self.code = code
        super().__init__(message)


class PaymentProcessor:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def find_by_idempotency_key(self, key: str) -> Transaction | None:
        result = await self.session.execute(select(Transaction).where(Transaction.idempotency_key == key))
        return result.scalar_one_or_none()

    async def process_payment(
        self,
        merchant_id: UUID,
        amount_cents: int,
        currency: str = "usd",
        payment_method_id: UUID | None = None,
        description: str | None = None,
        metadata: dict | None = None,
        idempotency_key: str | None = None,
    ) -> Transaction:
        """Process a payment through Stripe.

        1. Validate the merchant exists and is active
        2. Create a Stripe PaymentIntent on the connected account
        3. Record the transaction locally
        """
        # validate merchant
        merchant = await self._get_merchant(merchant_id)
        if merchant.status != MerchantStatus.active:
            raise PaymentError(
                f"Merchant {merchant_id} is not active (status: {merchant.status.value})",
                code="merchant_not_active",
            )

        if not merchant.stripe_account_id:
            raise PaymentError(
                "Merchant has not completed Stripe onboarding",
                code="stripe_not_connected",
            )

        # resolve payment method
        stripe_pm_id = None
        if payment_method_id:
            pm = await self._get_payment_method(payment_method_id, merchant_id)
            stripe_pm_id = pm.stripe_payment_method_id

        # create local transaction record first (in pending state)
        txn = Transaction(
            merchant_id=merchant_id,
            amount_cents=amount_cents,
            currency=currency,
            status=TransactionStatus.pending,
            description=description,
            payment_method_id=payment_method_id,
            metadata_=metadata or {},
            idempotency_key=idempotency_key,
        )
        self.session.add(txn)
        await self.session.flush()  # get the ID

        # create Stripe PaymentIntent
        try:
            intent_params = {
                "amount": amount_cents,
                "currency": currency,
                "description": description,
                "metadata": {
                    "paygrid_transaction_id": str(txn.id),
                    "merchant_id": str(merchant_id),
                },
                "transfer_data": {
                    "destination": merchant.stripe_account_id,
                },
            }
            if stripe_pm_id:
                intent_params["payment_method"] = stripe_pm_id
                intent_params["confirm"] = True

            # NOTE: we use our own idempotency key to avoid duplicate charges
            # if the client retries. Stripe's idempotency window is 24h.
            pi = stripe.PaymentIntent.create(
                **intent_params,
                idempotency_key=f"pg_{idempotency_key}" if idempotency_key else None,
            )

            txn.stripe_payment_intent_id = pi.id
            txn.status = (
                TransactionStatus.processing if pi.status == "requires_action" else TransactionStatus.processing
            )

            # HACK(jchen): stripe sometimes returns "requires_capture" for
            # confirmed intents on certain card brands. we treat both as
            # processing and let the webhook handler sort it out. we should
            # probably handle this more cleanly but it works for now.
            if pi.status == "succeeded":
                txn.status = TransactionStatus.completed
                txn.stripe_charge_id = pi.latest_charge

            logger.info(
                "stripe payment intent created",
                extra={
                    "transaction_id": str(txn.id),
                    "stripe_pi": pi.id,
                    "stripe_status": pi.status,
                },
            )

        except stripe.StripeError as e:
            txn.status = TransactionStatus.failed
            txn.failure_code = e.code if hasattr(e, "code") else "stripe_error"
            txn.failure_message = str(e.user_message) if hasattr(e, "user_message") else str(e)
            logger.error(
                "stripe payment intent failed",
                extra={"transaction_id": str(txn.id), "error": str(e)},
            )

        txn.updated_at = datetime.utcnow()
        await self.session.commit()
        await self.session.refresh(txn)
        return txn

    async def refund_payment(
        self,
        transaction_id: UUID,
        amount_cents: int | None = None,
        reason: str = "requested_by_customer",
    ) -> Transaction:
        """Issue a full or partial refund via Stripe."""
        result = await self.session.execute(select(Transaction).where(Transaction.id == transaction_id))
        txn = result.scalar_one_or_none()
        if not txn:
            raise PaymentError("Transaction not found", code="not_found")

        if txn.status not in (TransactionStatus.completed,):
            raise PaymentError(
                f"Cannot refund transaction in '{txn.status.value}' state",
                code="invalid_state",
            )

        try:
            refund_params = {
                "payment_intent": txn.stripe_payment_intent_id,
                "reason": reason,
            }
            if amount_cents:
                refund_params["amount"] = amount_cents

            refund = stripe.Refund.create(**refund_params)

            if amount_cents and amount_cents < txn.amount_cents:
                txn.status = TransactionStatus.partially_refunded
            else:
                txn.status = TransactionStatus.refunded

            txn.updated_at = datetime.utcnow()
            await self.session.commit()

            logger.info(
                "refund issued",
                extra={
                    "transaction_id": str(txn.id),
                    "refund_id": refund.id,
                    "amount_cents": amount_cents or txn.amount_cents,
                },
            )

        except stripe.StripeError as e:
            raise PaymentError(f"Stripe refund failed: {e}", code="stripe_refund_error")

        return txn

    async def cancel_payment(self, txn: Transaction) -> Transaction:
        """Cancel a pending/processing payment by voiding the Stripe PaymentIntent."""
        if txn.stripe_payment_intent_id:
            try:
                stripe.PaymentIntent.cancel(txn.stripe_payment_intent_id)
            except stripe.StripeError as e:
                raise PaymentError(f"Failed to cancel Stripe PI: {e}", code="stripe_cancel_error")

        txn.status = TransactionStatus.cancelled
        txn.updated_at = datetime.utcnow()
        await self.session.commit()
        return txn

    async def _get_merchant(self, merchant_id: UUID) -> Merchant:
        result = await self.session.execute(select(Merchant).where(Merchant.id == merchant_id))
        merchant = result.scalar_one_or_none()
        if not merchant:
            raise PaymentError(f"Merchant {merchant_id} not found", code="merchant_not_found")
        return merchant

    async def _get_payment_method(self, pm_id: UUID, merchant_id: UUID) -> PaymentMethod:
        result = await self.session.execute(
            select(PaymentMethod).where(
                PaymentMethod.id == pm_id,
                PaymentMethod.merchant_id == merchant_id,
            )
        )
        pm = result.scalar_one_or_none()
        if not pm:
            raise PaymentError("Payment method not found or does not belong to merchant", code="pm_not_found")
        return pm
