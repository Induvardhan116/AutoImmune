import os
import re
from google import genai
from google.genai import types

DEFAULT_MODEL = os.getenv("AUTOIMMUNE_MODEL", "gemini-2.5-flash")

SYSTEM_PROMPT = """You are an autonomous vulnerability patching engine inside a Cyber Reasoning System.
Your job is to fix the root-cause security vulnerability shown in the sanitizer crash trace while preserving all normal functionality.

STRICT RULES:
1. Return ONLY a valid unified git diff patch for the exact relative file path provided (using `--- a/...` and `+++ b/...`).
2. Keep the patch minimal - do not delete existing features or change expected output formatting for valid inputs.
3. Do not include explanations or prose outside the diff."""


def _strip_fences(text: str) -> str:
    match = re.search(r"```(?:diff|patch)?\s*\n(.*?)```", text, re.DOTALL)
    return match.group(1).strip() + "\n" if match else text.strip() + "\n"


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
            "Fix the issue and output a corrected unified diff."
        )

    response = client.models.generate_content(
        model=DEFAULT_MODEL,
        contents=prompt,
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            temperature=0.1,
        ),
    )
    return _strip_fences(response.text or "")