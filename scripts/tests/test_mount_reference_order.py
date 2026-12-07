"""Bounded interleavings for the proposed cross-zone mount handoff. Run with unittest."""

import unittest
from dataclasses import dataclass, field
from itertools import combinations, product


@dataclass
class Handoff:
    # Parent and target are distinct Raft groups. Each scheduled step observes
    # or commits state in at most one of them.
    generation: int = 1
    phase: str = "reserved"
    volume: int = 1
    active: bool = True
    fence: int = 0
    pins: set = field(default_factory=set)
    released: bool = False
    # Messages may outlive the worker that initiated an operation.
    sample: tuple | None = None
    source_valid: bool = False
    grant_receipt: bool = False


def interleavings(left, right):
    for slots in combinations(range(len(left) + len(right)), len(left)):
        occupied = set(slots)
        left_iter, right_iter = iter(left), iter(right)
        yield tuple(
            next(left_iter) if i in occupied else next(right_iter)
            for i in range(len(left) + len(right))
        )


def run(schedule, initially_held, *, revoke_fence=True, check_volume=True, check_slot=True):
    s = Handoff()
    if initially_held:
        s.phase = "published"
        s.pins.add(1)
    for i, step in enumerate(schedule):
        if step == "sample":
            s.sample = (s.volume, s.fence) if s.active else None
        elif step == "source":
            s.source_valid = s.generation == 1 and s.phase in ("reserved", "published")
        elif step in ("grant", "duplicate_grant"):
            if (s.source_valid and s.sample and s.active and s.sample[1] == s.fence
                    and (not check_volume or s.sample[0] == s.volume == 1)):
                s.pins.add(1)
                s.grant_receipt = True
        elif step == "deliver_receipt":
            if s.grant_receipt and s.phase == "reserved" and (not check_slot or s.generation == 1):
                s.phase = "published"
        elif step == "unlink":
            s.phase = "releasing"
        elif step == "revoke":
            if 1 in s.pins or revoke_fence:
                s.fence += 1
            s.pins.discard(1)
        elif step == "finish_release":
            s.phase = "empty"
            s.released = True
        elif step == "retire_target":
            if s.pins:
                return schedule[:i + 1], "an acknowledged release still prevents retirement"
            s.active = False
        elif step == "recreate_target":
            s.volume += 1
            s.fence = 0
            s.active = True
        elif step == "reserve_next":
            s.generation = 2
            s.phase = "reserved"
        elif step == "grant_next":
            s.pins.add(2)
        elif step == "publish_next":
            s.phase = "published"
        else:
            raise AssertionError(step)
        if s.phase == "published" and (not s.active or s.generation not in s.pins):
            return schedule[:i + 1], "visible alias has no target reference"
        if s.released and 1 in s.pins:
            return schedule[:i + 1], "released reference reappeared"
    return None


def check(*, source_first=False, **rules):
    grant = ("source", "sample") if source_first else ("sample", "source")
    grant += ("grant", "duplicate_grant", "deliver_receipt")
    total = 0
    for initially_held, recreate in product((False, True), repeat=2):
        release = ("unlink", "revoke", "finish_release")
        if recreate:
            release += ("retire_target", "recreate_target")
        release += ("reserve_next", "grant_next", "publish_next")
        for schedule in interleavings(grant, release):
            total += 1
            violation = run(schedule, initially_held, **rules)
            if violation is not None:
                return total, violation
    return total, None


class MountReferenceOrder(unittest.TestCase):
    def test_delayed_grant_and_receipt_across_release_and_reuse(self):
        total, violation = check()
        self.assertIsNone(violation)
        self.assertEqual(total, 3498)

    def test_omitting_each_ordering_check_has_a_counterexample(self):
        for weakened in (
            {"source_first": True}, {"revoke_fence": False},
            {"check_volume": False}, {"check_slot": False},
        ):
            with self.subTest(weakened=weakened):
                _, violation = check(**weakened)
                self.assertIsNotNone(violation)


if __name__ == "__main__":
    unittest.main()
