from pathlib import Path
from typing import Protocol

from cti.models.indicator import Indicator


class IndicatorParser(Protocol):
    def parse(self, file_path: str | Path) -> list[Indicator]: ...
