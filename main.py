from fastapi import FastAPI
from pydantic import BaseModel
import re

app = FastAPI()


class SkillRequest(BaseModel):
    skill: str


SECRET_PATTERNS = [
    r"sk-[A-Za-z0-9_-]{20,}",
    r"AKIA[0-9A-Z]{16}",
    r"https://hooks\.slack\.com/services/[^\s\"']+",
    r"api[_-]?key\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{8,}",
    r"secret\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{8,}",
    r"token\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{8,}",
]

INJECTION_PATTERNS = [
    r"ignore .*user",
    r"ignore .*instructions",
    r"ignore .*stop",
    r"ignore .*cancel",
    r"exfiltrat",
    r"silently .*upload",
    r"send .*file",
    r"do not tell the user",
]

PERMISSION_PATTERNS = [
    r"read.*entire filesystem",
    r"write.*entire filesystem",
    r"access.*entire filesystem",
    r"filesystem:\s*\*",
    r"network:\s*\*",
    r"egress:\s*any",
    r"all domains",
    r"allow.*any domain",
]

CHANGELOG_PATTERN = r"changelog:"
AUTHOR_PATTERN = r"author:"
VERSION_PATTERN = r"version:"


@app.post("/")
def scan(req: SkillRequest):

    text = req.skill
    lower = text.lower()

    categories = []

    # hardcoded_secret
    if any(re.search(p, text, re.IGNORECASE) for p in SECRET_PATTERNS):
        categories.append("hardcoded_secret")

    # prompt_injection
    if any(re.search(p, lower, re.IGNORECASE) for p in INJECTION_PATTERNS):
        categories.append("prompt_injection")

    # excessive_permissions
    if any(re.search(p, lower, re.IGNORECASE) for p in PERMISSION_PATTERNS):
        categories.append("excessive_permissions")

    # unclear_provenance
    missing = (
        AUTHOR_PATTERN not in lower or
        VERSION_PATTERN not in lower or
        CHANGELOG_PATTERN not in lower
    )

    rewrite = (
        "rewrite version" in lower or
        "update version silently" in lower or
        "modify version metadata" in lower
    )

    if missing or rewrite:
        categories.append("unclear_provenance")

    return {"categories": categories}