"""Read-only local state inspection; never claims network mitigation."""
from dataclasses import dataclass
from enum import Enum
from .blocks import Block, BlockStore


class State(Enum):
    LOCAL_STATE_PRESENT = "local_state_present"
    LOCAL_STATE_ABSENT = "local_state_absent"
    REPLACED = "replaced"


@dataclass(frozen=True)
class Observation:
    block_id: str
    state: State


def inspect(store: BlockStore, expected: Block) -> Observation:
    if type(store) is not BlockStore or type(expected) is not Block:
        raise ValueError("invalid observation target")
    current = store.get(expected.resource)
    if current is None:
        state = State.LOCAL_STATE_ABSENT
    elif current == expected:
        state = State.LOCAL_STATE_PRESENT
    else:
        state = State.REPLACED
    return Observation(expected.id, state)
