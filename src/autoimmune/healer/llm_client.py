import json
import os
from pathlib import Path
import re
import time
from google import genai
from google.genai import types

FALLBACK_MODELS = [
    os.getenv("AUTOIMMUNE_MODEL", "gemini-3.5-flash-lite"),
    "gemini-3-flash",
    "gemini-2.5-flash-lite",
]

SYSTEM_PROMPT = """You are an autonomous vulnerability patching engine inside a Cyber Reasoning System.
Fix the root-cause security vulnerability shown in the exploit trace while preserving all normal functionality.

STRICT RULES:
1. Return ONLY a raw unified git diff for the exact relative file path provided (`--- a/...` and `+++ b/...`).
2. Do NOT wrap the output in markdown code fences (no ```).
3. Keep the patch minimal and preserve expected output formatting for all valid inputs."""


def _extract_diff(text: str) -> str:
    cleaned = re.sub(r"^```[a-zA-Z]*\s*$", "", text.strip(), flags=re.MULTILINE).strip()
    lines = cleaned.splitlines()
    for i, line in enumerate(lines):
        if line.startswith("--- "):
            cleaned = "\n".join(lines[i:]).strip()
            break
    return cleaned + "\n"


def _load_target_metadata(target_dir: Path | str | None) -> dict:
    if not target_dir:
        return {}
    manifest_path = Path(target_dir) / "target.json"
    if not manifest_path.is_file():
        return {}
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def build_patch_prompt(
    rel_file_path: str,
    source_code: str,
    exploit_trace: str,
    language: str = "c",
    feedback: str = "",
    cwe_id: str = "",
    target_name: str = "",
    target_context: dict | None = None,
) -> str:
    ctx = target_context or {}
    resolved_cwe = cwe_id or ctx.get("cwe_id") or ctx.get("cwe") or ""
    resolved_name = target_name or ctx.get("name") or ""

    header_lines = [f"Target file: {rel_file_path} (language: {language})"]
    if resolved_name:
        header_lines.append(f"Target service: {resolved_name}")
    if resolved_cwe:
        header_lines.append(f"Vulnerability class (CWE): {resolved_cwe}")
    if ctx.get("description"):
        header_lines.append(f"Context: {ctx['description']}")

    prompt = (
        "\n".join(header_lines)
        + "\n\n"
        + f"Current source code:\n```{language}\n{source_code}\n```\n\n"
        + f"Captured exploit/sanitizer trace:\n```\n{exploit_trace}\n```\n"
    )
    if feedback:
        prompt += (
            f"\nPrevious patch attempt failed verification with:\n```\n{feedback}\n```\n"
            "Fix the issue and output a corrected raw unified diff."
        )
    return prompt


def generate_patch(
    rel_file_path: str,
    source_code: str,
    exploit_trace: str,
    language: str = "c",
    feedback: str = "",
    target_dir: Path | str | None = None,
    cwe_id: str = "",
    target_name: str = "",
    target_context: dict | None = None,
) -> str:
    client = genai.Client()

    if target_context is None and target_dir is not None:
        target_context = _load_target_metadata(target_dir)

    prompt = build_patch_prompt(
        rel_file_path=rel_file_path,
        source_code=source_code,
        exploit_trace=exploit_trace,
        language=language,
        feedback=feedback,
        cwe_id=cwe_id,
        target_name=target_name,
        target_context=target_context,
    )

    last_err: Exception | None = None
    for attempt in range(4):
        model_name = FALLBACK_MODELS[attempt % len(FALLBACK_MODELS)]
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=SYSTEM_PROMPT,
                    temperature=0.1,
                ),
            )
            return _extract_diff(response.text or "")
        except Exception as exc:
            last_err = exc
            time.sleep(2 ** attempt)

    raise RuntimeError(f"All model attempts failed: {last_err}")
