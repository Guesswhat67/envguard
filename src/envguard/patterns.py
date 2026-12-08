"""Curated secret regex signatures and generic assignment detectors."""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretPattern:
    """Named regex pattern representing a high-confidence secret format."""

    rule: str
    description: str
    regex: re.Pattern[str]


SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern(
        rule="secret.aws_access_key",
        description="AWS Access Key ID",
        regex=re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ),
    SecretPattern(
        rule="secret.github_token",
        description="GitHub Personal or OAuth Token",
        regex=re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    SecretPattern(
        rule="secret.stripe_live_key",
        description="Stripe Live Secret or Restricted Key",
        regex=re.compile(r"\b([sr]k_live_[0-9a-zA-Z]{24,})\b"),
    ),
    SecretPattern(
        rule="secret.anthropic_key",
        description="Anthropic API Key",
        regex=re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b"),
    ),
    SecretPattern(
        rule="secret.openai_key",
        description="OpenAI API Key",
        regex=re.compile(r"\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,})\b"),
    ),
    SecretPattern(
        rule="secret.google_api_key",
        description="Google / Gemini API Key",
        regex=re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
    ),
    SecretPattern(
        rule="secret.xai_api_key",
        description="xAI / Grok API Key",
        regex=re.compile(r"\b(xai-[A-Za-z0-9_-]{32,})\b"),
    ),
    SecretPattern(
        rule="secret.slack_token",
        description="Slack Bot or User Token",
        regex=re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"),
    ),
    SecretPattern(
        rule="secret.huggingface_token",
        description="Hugging Face Access Token",
        regex=re.compile(r"\b(hf_[A-Za-z0-9]{20,})\b"),
    ),
    SecretPattern(
        rule="secret.private_key_header",
        description="Private Key Block Header",
        regex=re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
    ),
    SecretPattern(
        rule="secret.database_url_credentials",
        description="Database Connection URI with Embedded Password",
        regex=re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s]+@[^\s\"']+)"
        ),
    ),
)

GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b([A-Za-z0-9_]*(?:secret|token|api_?key|private_?key|password|passwd|auth_?key|client_?secret)[A-Za-z0-9_]*)\b\s*[:=]\s*(['"])([^\2\r\n]{16,})\2"""
)
