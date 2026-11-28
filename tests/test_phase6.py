"""Phase 6 detector addition: CNT_PAYMENT_REQUEST (business email compromise wording)."""

from __future__ import annotations

import pytest

from phishlens.analysis import analyze_email
from phishlens.detectors import load_context
from phishlens.detectors.content_checks import ContentChecks
from phishlens.scoring.weights import default_weights
from tests.conftest import make_email


def _ids(subject: str, body: str) -> set[str]:
    email = make_email(subject=subject, body_text=body)
    return {f.id for f in ContentChecks().run(email, load_context())}


@pytest.mark.parametrize(
    "body",
    [
        "Please buy 5 Apple gift cards and send me the codes.",
        "Our bank details have changed, use the new account for this invoice.",
        "I need you to process a wire transfer before noon.",
        "أريد منك شراء بطاقات هدايا اليوم",
    ],
)
def test_payment_request_fires(body: str) -> None:
    assert "CNT_PAYMENT_REQUEST" in _ids("Request", body)


@pytest.mark.parametrize(
    "body",
    [
        "Your invoice for October is attached; payment is due in 30 days.",
        "Thanks for the payment, your receipt is attached.",
        "Gifted cardigans are back in stock.",  # no whole-phrase match
    ],
)
def test_payment_request_negative(body: str) -> None:
    assert "CNT_PAYMENT_REQUEST" not in _ids("Invoice", body)


def test_payment_request_weight_and_action() -> None:
    assert default_weights().points_for("CNT_PAYMENT_REQUEST", "medium") == 15
    email = make_email(
        subject="Urgent request",
        body_text="Are you at your desk? Buy gift cards and send me the codes.",
        reply_to="boss.private@outlook.com",
        from_addr="boss.office@gmail.com",
    )
    result = analyze_email(email)
    assert result.verdict == "suspicious"
    assert any("Do not pay or buy anything" in a for a in result.actions)
