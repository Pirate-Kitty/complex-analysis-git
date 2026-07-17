from pydantic import BaseModel


class Indicator(BaseModel):
    ioc_type: str  # ip|domain|url|hash_md5|hash_sha1|hash_sha256|email|other
    ioc_value: str
    normalized_value: str
    first_seen: str | None = None
    last_seen: str | None = None
    confidence: int = 50
    tlp: str | None = None
    tags: list[str] = []
    description: str | None = None
