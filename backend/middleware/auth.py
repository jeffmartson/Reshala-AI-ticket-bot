import hashlib
import hmac
import json
import os
import time
import urllib.parse
from typing import Optional

from fastapi import Header, HTTPException
from utils.db_config import get_bot_token, get_settings

MAX_AUTH_FUTURE_SKEW_SECONDS = 300


def _get_max_auth_age_seconds() -> int:
    raw = os.environ.get("TELEGRAM_AUTH_MAX_AGE_SECONDS", "86400")
    try:
        val = int(raw)
    except ValueError:
        return 86400
    return val if val > 0 else 86400


def _parse_allowed_manager_ids(settings: dict) -> set[int]:
    raw_ids = settings.get("allowed_manager_ids") or []
    allowed: set[int] = set()
    for item in raw_ids:
        try:
            allowed.add(int(item))
        except (TypeError, ValueError):
            continue
    return allowed


async def verify_telegram_auth(
    x_telegram_init_data: Optional[str] = Header(None, alias="X-Telegram-Init-Data")
):
    """
    Validates Telegram WebApp initData signature, freshness, and manager allowlist.
    Expects header: X-Telegram-Init-Data
    """
    skip_auth = os.environ.get("SKIP_AUTH", "false").lower() == "true"

    if not x_telegram_init_data:
        if skip_auth:
            config = get_settings() or {}
            allowed = sorted(_parse_allowed_manager_ids(config))
            manager_id = allowed[0] if allowed else 0
            return {"id": manager_id, "first_name": "Dev", "last_name": "Manager", "username": "dev_manager"}

        raise HTTPException(status_code=401, detail="Missing X-Telegram-Init-Data header")

    bot_token = get_bot_token()
    if not bot_token:
        raise HTTPException(status_code=500, detail="Bot token not configured")

    try:
        parsed_data = urllib.parse.parse_qs(x_telegram_init_data, keep_blank_values=True)
        data_dict = {k: v[0] for k, v in parsed_data.items()}

        if "hash" not in data_dict:
            raise HTTPException(status_code=401, detail="Invalid initData: missing hash")

        hash_value = data_dict.pop("hash")
        data_check_string = "\n".join(f"{k}={data_dict[k]}" for k in sorted(data_dict.keys()))

        secret_key = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
        calculated_hash = hmac.new(secret_key, data_check_string.encode(), hashlib.sha256).hexdigest()

        if not hmac.compare_digest(calculated_hash, hash_value):
            raise HTTPException(status_code=403, detail="Invalid initData signature")

        raw_auth_date = data_dict.get("auth_date")
        if raw_auth_date is None:
            raise HTTPException(status_code=401, detail="Invalid initData: missing auth_date")
        try:
            auth_date = int(raw_auth_date)
        except ValueError:
            raise HTTPException(status_code=401, detail="Invalid initData: malformed auth_date") from None

        now = int(time.time())
        max_age = _get_max_auth_age_seconds()
        if auth_date > now + MAX_AUTH_FUTURE_SKEW_SECONDS or now - auth_date > max_age:
            raise HTTPException(status_code=401, detail="Invalid initData: expired auth_date")

        user_data = json.loads(data_dict.get("user", "{}"))
        if not isinstance(user_data, dict) or "id" not in user_data or isinstance(user_data["id"], bool):
            raise HTTPException(status_code=401, detail="Invalid initData: missing user id")
        try:
            user_id = int(user_data["id"])
        except (TypeError, ValueError):
            raise HTTPException(status_code=401, detail="Invalid initData: malformed user id") from None

        allowed_ids = _parse_allowed_manager_ids(get_settings() or {})
        if not allowed_ids or user_id not in allowed_ids:
            raise HTTPException(status_code=403, detail="Forbidden: manager not allowlisted")

        return user_data

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="Auth failed") from None
