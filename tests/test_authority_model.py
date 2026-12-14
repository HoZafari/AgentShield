"""Exhaustive reachability of the abstract atomic dispatch model, not code verification."""
from collections import deque


def test_reachable_states_and_invariants():
    initial = (False, False, 0)
    queue = deque([initial])
    visited = {initial}
    while queue:
        revoked, consumed, effects = queue.popleft()
        assert 0 <= effects <= 1
        assert effects == 0 or consumed
        transitions = []
        if not revoked:
            transitions.append((True, consumed, effects))
        if not revoked and not consumed:
            transitions.append((revoked, True, effects + 1))
        if revoked:
            assert not any(n[2] > effects for n in transitions)
        for nxt in transitions:
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    assert len(visited) == 4
