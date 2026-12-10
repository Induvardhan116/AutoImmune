import os
import re
from google import genai
from google.genai import types

DEFAULT_MODEL = os.getenv("AUTOIMMUNE_MODEL", "gemini-3.5-flash-lite")

SYSTEM_PROMPT = """You are an autonomous vulnerability patching engine inside a Cyber Reasoning System.
Fix the root-cause security vulnerability shown in the sanitizer crash trace while preserving all normal functionality.

STRICT RULES:
1. Return ONLY a raw unified git diff for the exact relative file path provided (`--- a/...` and `+++ b/...`).
2. Do NOT wrap the output in markdown code fences (no ```).
3. Keep the patch minimal and preserve expected output formatting for valid inputs."""


def _extract_diff(text: str) -> str:
    cleaned = re.sub(r"^```[a-zA-Z]*\s*$", "", text.strip(), flags=re.MULTILINE).strip()
    lines = cleaned.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("--- "):
            cleaned = "\n".join(lines[i:]).strip()
            break
    return cleaned + "\n"


def generate_patch(
    rel_file_path: str,
    source_code: str,
    crash_trace: str,
    feedback: str = "",
) -> str:
    client = genai.Client()

    prompt = (
        f"Target file: {rel_file_path}\n\n"
        f"Current source code:\n```c\n{source_code}\n```\n\n"
        f"Captured AddressSanitizer crash trace:\n```\n{crash_trace}\n```\n"
    )
    if feedback:
        prompt += (
            f"\nPrevious patch attempt failed verification with:\n```\n{feedback}\n```\n"
            "Fix the issue and output a corrected raw unified diff."
        )

    response = client.models.generate_content(
        model=DEFAULT_MODEL,
        contents=prompt,
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            temperature=0.1,
        ),
    )
    return _extract_diff(response.text or "")
