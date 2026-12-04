from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    indicator: str
    category: str
    severity: str
    weight: int
    explanation: str

    def to_dict(self):
        return asdict(self)


class BaseAnalyzer(ABC):
    @abstractmethod
    def analyze(self, content: str) -> list[Finding]:
        raise NotImplementedError

    @staticmethod
    def finding(indicator, category, severity, weight, explanation):
        return Finding(indicator, category, severity, weight, explanation)
