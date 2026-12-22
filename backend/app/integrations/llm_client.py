"""Optional LLM HTTP client (OpenAI-compatible & Gemini REST) with credential scrubbing."""

from typing import Tuple

import httpx

from app.security.crypto import redact_json_or_text


SYSTEM_SECURITY_PROMPT = (
    "You are APISentinel AI Security Assistant. You assist application security engineers and developers "
    "with remediation guidance strictly based on the provided scanner findings. "
    "CRITICAL RULES: "
    "1. Never invent or claim any vulnerabilities not explicitly provided in the input context. "
    "2. Never represent a 'potential' finding as a 'confirmed' vulnerability. "
    "3. Keep responses actionable, accurate, and aligned with OWASP API Security Top 10 (2023)."
)


async def call_configured_llm(
    *,
    provider: str,
    api_url: str,
    model: str,
    api_key: str,
    user_prompt: str,
    timeout: float = 20.0,
) -> Tuple[bool, str]:
    """Send a scrubbed prompt to an optional external LLM provider."""
    scrubbed_prompt = redact_json_or_text(user_prompt, max_len=6000)

    if not api_key or provider == "none":
        return False, ""

    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            if provider == "gemini":
                endpoint = api_url.strip() or (
                    f"https://generativelanguage.googleapis.com/v1beta/models/{model or 'gemini-2.0-flash'}:generateContent"
                )
                resp = await client.post(
                    endpoint,
                    headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
                    json={
                        "system_instruction": {"parts": [{"text": SYSTEM_SECURITY_PROMPT}]},
                        "contents": [{"parts": [{"text": scrubbed_prompt}]}],
                        "generationConfig": {"temperature": 0.2},
                    },
                )
                if resp.status_code == 200:
                    data = resp.json()
                    text = (
                        data.get("candidates", [{}])[0]
                        .get("content", {})
                        .get("parts", [{}])[0]
                        .get("text", "")
                    )
                    if text:
                        return True, text
                return False, f"Gemini API returned HTTP {resp.status_code}"

            # Default: OpenAI-compatible Chat Completions endpoint
            endpoint = api_url.strip() or "https://api.openai.com/v1/chat/completions"
            resp = await client.post(
                endpoint,
                headers={
                    "Authorization": f"Bearer {api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": model or "gpt-4o-mini",
                    "temperature": 0.2,
                    "messages": [
                        {"role": "system", "content": SYSTEM_SECURITY_PROMPT},
                        {"role": "user", "content": scrubbed_prompt},
                    ],
                },
            )
            if resp.status_code == 200:
                data = resp.json()
                text = data.get("choices", [{}])[0].get("message", {}).get("content", "")
                if text:
                    return True, text
            return False, f"LLM endpoint returned HTTP {resp.status_code}"
    except httpx.HTTPError as exc:
        return False, f"LLM request failed: {exc}"
