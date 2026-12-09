"""Check results: each check is a row with an expected and an actual value and a verdict.

ok          the control behaves as designed
FINDING     behaves as expected, but the expected behaviour is a known, accepted weakness (reported, never fails)
UNEXPECTED  does not match the expectation: the test that recorded it fails
INFO        informational, never fails
"""

from dataclasses import asdict, dataclass

OK, FINDING, UNEXPECTED, INFO = "ok", "FINDING", "UNEXPECTED", "INFO"


@dataclass
class Row:
    id: str
    group: str
    description: str
    expected: str
    actual: str
    verdict: str
    note: str = ""


class Results:
    def __init__(self):
        self.rows: list[Row] = []

    def check(
        self,
        id: str,
        group: str,
        description: str,
        expected: str,
        actual: str,
        finding: bool = False,
        note: str = "",
    ) -> Row:
        if expected != actual:
            verdict = UNEXPECTED
        elif finding:
            verdict = FINDING
        else:
            verdict = OK
        row = Row(id, group, description, expected, actual, verdict, note)
        self.rows.append(row)
        return row

    def info(self, id: str, group: str, description: str, value: str) -> Row:
        row = Row(id, group, description, "-", value, INFO)
        self.rows.append(row)
        return row

    def unexpected(self, group: str) -> list[Row]:
        return [r for r in self.rows if r.group == group and r.verdict == UNEXPECTED]

    def table(self, only: set[str] | None = None) -> str:
        rows = [r for r in self.rows if only is None or r.verdict in only]
        if not rows:
            return ""
        lines = [f"{'ID':<7} {'CHECK':<66} {'EXPECTED':<9} {'ACTUAL':<9} VERDICT"]
        for r in rows:
            desc = r.description if len(r.description) <= 66 else r.description[:63] + "..."
            lines.append(
                f"{r.id:<7} {desc:<66} {r.expected:<9} {r.actual:<9} {r.verdict}"
            )
        return "\n".join(lines)

    def counts(self) -> dict[str, int]:
        c = {OK: 0, FINDING: 0, UNEXPECTED: 0, INFO: 0}
        for r in self.rows:
            c[r.verdict] += 1
        return c

    def as_dicts(self) -> list[dict]:
        return [asdict(r) for r in self.rows]


def assert_none_unexpected(results: Results, group: str):
    bad = results.unexpected(group)
    assert not bad, "unexpected results:\n" + "\n".join(
        f"  {r.id} {r.description}: expected {r.expected}, got {r.actual}" for r in bad
    )
