def allocate_installment(total_cents: int, installments: int) -> int:
    """
    Computes base installment amount in cents using floored integer division.

    @requires total_cents >= 0
    @requires installments > 0
    @ensures 0 <= result * installments <= total_cents
    """
    return total_cents // installments
