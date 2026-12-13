from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Order:
    order_id: str
    account: str
    qty: int
    price: int
    filled_qty: int = 0
    status: str = "OPEN"


class OrderEngine:
    def __init__(self, balances: dict[str, int]) -> None:
        self.available: dict[str, int] = dict(balances)
        self.reserved: dict[str, int] = {k: 0 for k in balances}
        self.orders: dict[str, Order] = {}

    def place(self, order_id: str, account: str, qty: int, price: int) -> Order:
        cost = qty * price
        if self.available.get(account, 0) < cost:
            raise ValueError("insufficient available balance")
        self.available[account] -= cost
        self.reserved[account] += cost
        order = Order(order_id=order_id, account=account, qty=qty, price=price)
        self.orders[order_id] = order
        return order

    def fill(self, order_id: str, fill_qty: int) -> None:
        order = self.orders[order_id]
        if order.status not in {"OPEN", "PARTIALLY_FILLED"}:
            raise ValueError(f"cannot fill order in status {order.status}")
        if fill_qty <= 0 or order.filled_qty + fill_qty > order.qty:
            raise ValueError("invalid fill_qty")
        order.filled_qty += fill_qty
        self.reserved[order.account] -= fill_qty * order.price
        order.status = "FILLED" if order.filled_qty == order.qty else "PARTIALLY_FILLED"

    def cancel(self, order_id: str) -> None:
        order = self.orders[order_id]
        if order.status != "OPEN":
            raise ValueError(f"cannot cancel order in status {order.status}")
        refund = order.qty * order.price
        self.reserved[order.account] -= refund
        self.available[order.account] += refund
        order.status = "CANCELED"
