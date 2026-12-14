"""The Cedar+Dogwood spike's replay scenarios as Event traces.

Source: spikes/policy-language/dogwood/scripts/replay.py, one trace per
session. Each scenario keeps the spike's principal, timing, amounts and
expected verdicts (29 in all).
"""

from __future__ import annotations

from authztools.verify.bounded import Event

LOOKUP = 'AgentCore::Action::"crm___lookup_customer"'
REFUND = 'AgentCore::Action::"crm___issue_refund"'
DELETE = 'AgentCore::Action::"crm___delete_customer"'
AMOUNT = "input.amountCents"


class Session:
    def __init__(self, user: str, role: str) -> None:
        self.user, self.role = user, role
        self.events: list[Event] = []
        self.expect: list[bool] = []  # the spike's expected verdict for each request

    def call(self, ts: int, action: str, cents: int, allow: bool) -> Session:
        fields = {AMOUNT: cents} if action == REFUND else {}
        self.events.append(Event(ts, "request", action, fields, None))
        self.expect.append(allow)
        if allow:  # the tool answers one tick later
            self.events.append(Event(ts + 1, "response", action, fields, None))
        return self

    def lookup(self, ts: int) -> Session:
        return self.call(ts, LOOKUP, 0, True)

    def refund(self, ts: int, cents: int, allow: bool) -> Session:
        return self.call(ts, REFUND, cents, allow)


def scenarios() -> dict[str, Session]:
    s: dict[str, Session] = {}
    # T1 prerequisite: no lookup yet; lookup 10 s ago; over the sales bound; lookup > 1 h old
    t = Session("alice", "sales_analyst_us").refund(0, 20000, False).lookup(10)
    s["t1_prerequisite"] = t.refund(20, 20000, True).refund(30, 60000, False).refund(3700, 20000, False)
    # T2: the 4th attempt within 5 minutes is denied; allowed again once the window slides
    t = Session("alice", "sales_analyst_us").lookup(0)
    for i, ok in enumerate([True, True, True, False]):
        t.refund(10 + 10 * i, 1000, ok)
    s["t2_rate"] = t.refund(400, 1000, True)
    # T2 bypass: a new (caller-chosen) session starts with empty history
    s["t2_rate_new_session"] = Session("alice", "sales_analyst_us").lookup(50).refund(60, 1000, True)
    # T3: exactly 1,000,000 cents is allowed; one more cent is not
    t = Session("frank", "finance_analyst").lookup(0).refund(10, 600000, True).refund(700, 400000, True)
    s["t3_budget"] = t.refund(1400, 1, False)
    # T3: a denied negative refund does not offset the budget
    t = Session("frank", "finance_analyst").lookup(0).refund(10, 600000, True).refund(700, -1000000, False)
    s["t3_budget_negative"] = t.lookup(1300).refund(1400, 1000000, False)
    # T2 counts denied attempts: three over-bound refunds, then the 4th attempt trips the limit
    t = Session("bob", "sales_analyst_eu").lookup(0)
    s["t2_denied_attempts_count"] = (
        t.refund(10, 90000, False).refund(20, 90000, False).refund(30, 90000, False).refund(40, 100, False)
    )
    # A3 is not temporal
    s["a3_delete"] = Session("frank", "finance_analyst").lookup(0).call(10, DELETE, 0, False)
    return s
