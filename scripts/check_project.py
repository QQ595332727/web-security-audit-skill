"""Check this trusted repository's contracts, syntax and local document links."""

from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path

from jsonschema import Draft202012Validator
import yaml

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {".venv", ".git", "__pycache__", "dist", "build"}


def check():
    checked = 0
    links = 0
    for directory, names, files in os.walk(ROOT):
        names[:] = [name for name in names if name not in EXCLUDED and not name.endswith(".egg-info")]
        for name in files:
            path = Path(directory) / name
            if path.suffix not in (".py", ".md", ".json", ".toml", ".yaml", ".yml", ".in") and name not in (
                "LICENSE",
                "NOTICE",
                ".gitignore",
            ):
                continue
            text = path.read_text(encoding="utf-8")
            if not text.endswith("\n") or re.search(r"[ \t]+\n", text):
                raise ValueError("Text formatting failed: " + str(path.relative_to(ROOT)))
            if path.suffix == ".py":
                ast.parse(text)
            if path.name.endswith(".schema.json"):
                Draft202012Validator.check_schema(json.loads(text))
            if path.suffix == ".md":
                for target in re.findall(r"(?<!!)\[[^\]]*\]\(([^)]+)\)", text):
                    if re.match(r"^(https?:|mailto:|#)", target):
                        continue
                    resolved = (path.parent / target.split("#")[0]).resolve()
                    if not resolved.is_relative_to(ROOT) or not resolved.exists():
                        raise ValueError("Broken local link: " + str(path.relative_to(ROOT)))
                    links += 1
            checked += 1
    skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
    metadata = yaml.safe_load(skill.split("---", 2)[1])
    if metadata["name"] != "web-security-audit-skill" or not metadata["description"]:
        raise ValueError("Skill metadata is invalid.")
    print(
        json.dumps(
            {"files_checked": checked, "relative_links": links, "schemas_valid": True, "skill_valid": True}
        )
    )


if __name__ == "__main__":
    check()
