from typing import Protocol

from pydantic import BaseModel

from cti.llm.base import LLMBackend


class Subagent(Protocol):
    def analyze(
        self,
        events: list[BaseModel],
        indicators: list,
        backend: LLMBackend | None,
    ) -> list[BaseModel]: ...
