from enum import Enum

from pydantic import BaseModel


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


class Finding(BaseModel):
    plugin: str
    title: str
    severity: Severity
    endpoint: str
    description: str
    evidence: dict = {}
    remediation: str = ""
