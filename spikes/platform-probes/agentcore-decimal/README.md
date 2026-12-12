# Probe: AgentCore Policy number → `decimal` conversion (`authztools-hl5`)

**Date:** 2026-12-12 · **Region:** us-east-1 · **Result file:** [`results.json`](results.json)
**Reproduce:** `AWS_PROFILE=<sandbox> uv run --with boto3 python3 probe.py setup|probe|teardown`

## Question

AgentCore converts a JSON `number` tool argument to Cedar `decimal`,
which has at most 4 decimal places. The developer guide says the value is
"truncated" but gives no detail. If the value is truncated, then
`amount <= 10000.0` allows 10000.00009. The Cedar spike's I6 proof assumed
the conversion was exact. What does a live gateway actually do?

## Method

`probe.py` creates:

- an echo Lambda;
- an MCP gateway with `AWS_IAM` inbound auth and one Lambda target, `crm`,
  with one tool per probe (`amount: number`, required);
- a policy engine attached in `ENFORCE` mode, holding one `permit` per
  probe condition (see `POLICIES`).

It then sends 48 `tools/call` requests. Each request carries a raw JSON
number literal, sent byte for byte and never through a Python float.
For each request the probe records the decision and the value the Lambda
received. Teardown deletes everything; the account was checked empty
afterwards.

## Findings

1. **Rounding, not truncation, and not rejection.** Values are rounded to
   4 places, to the nearest value.
   - `10000.00009` is **denied** by `<= 10000.0`; truncation would have
     allowed it.
   - `10000.00001` and `10000.00004999` are **allowed**.
   - `1.23454` equals `1.2345`; `1.23455` and `1.23456` equal `1.2346`.
2. **The rounding works on the IEEE-754 double, not on the JSON text.**
   - `10000.0000499999999999` is below the tie as text, but its nearest
     double is 10000.00005000000055…. That rounds up, so the request is
     **denied**. Rounding the text would have allowed it.
   - Likewise `0.0000499999999999999999` passes `> 0.0`, and
     `1.234549999999999999999` equals `1.2346`.
3. **Exact binary ties round half to even.**
   - `0.03125` (1/32) becomes `0.0312`, not `0.0313`.
   - `0.09375` (3/32) becomes `0.0938`, not `0.0937`, so this is not
     rounding toward zero.
   - `-0.03125` becomes `-0.0312`.

   This matches Java's `new BigDecimal(double).setScale(4, HALF_EVEN)`.
4. **The tool receives the original value, not the rounded one.** The
   Lambda saw `10000.00001` and `10000.00004999` while the policy
   compared `10000.0`. So with `amount <= B`, a call can reach the tool
   with any amount up to **B + 0.00005** (exclusive, apart from ties).
   The policy check is therefore not a sound guard on the value the tool
   acts on.
5. **Values outside the `decimal` range fail closed.**
   `922337203685477.5807` (decimal max), `922337203685478` and `1e300`
   are all denied with "Policy Evaluation Internal Failure".
6. **Underflow becomes 0.** `1e-300` fails `> 0.0`, and `-0.00001` fails
   `< 0.0`.
7. **The wrong JSON type fails closed.** A string `"5"`, `null` or `true`
   for a `number` parameter is denied with "Value does not match expected
   type".
8. **Exponent notation is accepted.** `1e4` passes `<= 10000.0`, and
   `1.00000001e4` (10000.0001) fails it.

## Translator rule (chosen)

Let `q(v)` be the double nearest `v`, rounded half-even to 4 places.
That is the value Cedar sees, while the tool receives `v`. The
translator can only test `q`. So for a source comparison of a number
argument `x` against a literal `c` (at most 4 places), it picks the
encoding by the **polarity** of the leaf. In a `permit` it emits a
condition that implies the source condition (an under-approximation).
In a `forbid` it emits one that the source condition implies (an
over-approximation). Either way, the emitted policy never allows more
than the source.

| Source leaf | In a `permit` (must imply the source) | In a `forbid` (must be implied by the source) |
|---|---|---|
| `x < c` | `q < c` | `q <= c` |
| `x <= c` | `q < c` (completeness gap: `x` in [c − 0.00005, c] is denied, **including `c`**) | `q <= c` |
| `x > c` | `q > c` | `q >= c` |
| `x >= c` | `q > c` (gap: `x` in [c, c + 0.00005] denied, including `c`) | `q >= c` |
| `x == c` | `false` (folded fail-closed, reported untranslatable) | `q == c` |
| `x != c` | `q != c` | `true` |

- **Negation flips polarity.** The table applies to comparison leaves
  in negation normal form. Before applying it, the translator pushes
  every `!` down to the leaves, using `!(x <= c)` ≡ `x > c`,
  `!(x < c)` ≡ `x >= c` and `!(x == c)` ≡ `x != c`, and De Morgan's laws
  for `&&` and `||`.
  - Equivalently, a leaf under an odd number of negations takes the
    other column.
  - Applying the permit column directly inside a `!` is unsound. For
    example, a permit `!(x <= c)` would become `!(q < c)`, which allows
    `x = c` even though the source denies it.
  - Negation of a non-comparison subterm that contains a number
    comparison, such as `!(has amount && ...)`, is normalised the same
    way. When normalisation is not possible, the translator rejects the
    rule.
- **Why this is sound.** In the permit column, `q < c` means
  `q <= c − 0.0001`, so the double is at most `c − 0.00005`, which is
  less than `c`. The same argument works in mirror image for the other
  rows. In the forbid column, the source condition implies the emitted
  one, because rounding moves a value by at most 0.00005 and never
  across `c`.
- **Range limit.** The double's own rounding error must stay below
  0.00005. That holds for |x| < 2^39 (about 5.5 × 10^11). Beyond that,
  the translator rejects the comparison.
- **Opt-in exact mode.** A deployment can declare, for a parameter, that
  its inputs never carry more than 4 decimal places (for example, the
  tool rejects them, or amounts are in cents). The translator then
  emits the comparisons exactly. The declaration is recorded as a
  platform-model assumption in the audit report's trust base, with this
  probe as its validation.
- **Effect on the reference policy.** A2's `amount <= 500.0` and
  `<= 10000.0` become `lessThan(...)` under the default rule. T-010
  (exactly 500, allowed) then becomes a reported completeness gap on
  AgentCore. With exact mode declared for `amount`, it does not.
- **Integers.** JSON Schema `integer` maps to Cedar `Long`, which this
  probe did not test. Integer bounds need no tightening if the
  conversion is exact. Probe it before relying on that.
