"""Like bot engine: refreshes guest JWTs and sends profile likes.

Accounts live in like_data/accounts_<region>.json ([{"uid","password"}]).
Tokens are generated through TOKEN_API_URL and cached in like_data/token_<region>.json.
"""
import asyncio
import base64
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional

import aiohttp
import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

import like_count_pb2
import like_pb2
import uid_generator_pb2

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("LIKE_DATA_DIR", os.path.join(BASE_DIR, "like_data"))
TOKEN_API_URL = os.environ.get("TOKEN_API_URL", "http://168.220.88.145:5000/api/jwt")
TOKEN_REFRESH_SECONDS = int(os.environ.get("AUTO_REFRESH_SECONDS", "21600"))
POOL_SIZE = int(os.environ.get("LIKE_POOL_SIZE", "15"))
TOKEN_BATCH_SIZE = int(os.environ.get("TOKEN_BATCH_SIZE", "225"))
SUPPORTED_REGIONS = ("BD", "IND", "BR", "US", "SAC", "NA")

_AES_KEY = b"4>!?DMF*4U+:T$.4"
_AES_IV = b"tru1*eN!tIC.b}j~"
_HEADERS = {
    "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)",
    "Connection": "Keep-Alive",
    "Accept-Encoding": "gzip",
    "Content-Type": "application/x-www-form-urlencoded",
    "Expect": "100-continue",
    "X-Unity-Version": "2018.4.11f1",
    "X-GA": "v1 1",
    "ReleaseVersion": "OB56",
}

_regen_lock = threading.Lock()
_last_regen: Dict[str, float] = {}
_batch_index: Dict[str, int] = {}
_uid_locks: Dict[str, asyncio.Lock] = {}
_api_fail_until: Dict[str, float] = {}
_pool_building: Dict[str, bool] = {}
_pool_progress: Dict[str, str] = {}
_pool_lock = threading.Lock()


class LikeError(Exception):
    pass


def _region(r: str) -> str:
    return (r or "BD").strip().upper()


def _accounts_path(region: str) -> str:
    return os.environ.get(f"ACCOUNTS_FILE_{region}", os.path.join(DATA_DIR, f"accounts_{region.lower()}.json"))


def _tokens_path(region: str) -> str:
    return os.environ.get(f"TOKEN_FILE_{region}", os.path.join(DATA_DIR, f"token_{region.lower()}.json"))


def _urls(region: str):
    if region == "IND":
        host = "https://client.ind.freefiremobile.com"
    elif region in ("BR", "US", "SAC", "NA"):
        host = "https://client.us.freefiremobile.com"
    else:
        host = "https://clientbp.ppmainecoonghj.com"
    return host + "/LikeProfile", host + "/GetPlayerPersonalShow"


def _encrypt(data: bytes) -> bytes:
    return AES.new(_AES_KEY, AES.MODE_CBC, _AES_IV).encrypt(pad(data, AES.block_size))


def load_accounts(region: str) -> List[Dict[str, str]]:
    path = _accounts_path(region)
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return []
    out = []
    for it in data if isinstance(data, list) else []:
        if isinstance(it, dict):
            uid, pw = str(it.get("uid", "")).strip(), str(it.get("password", "")).strip()
            if uid and pw:
                out.append({"uid": uid, "password": pw})
    return out


def _fetch_token(acc: Dict[str, str]) -> Optional[str]:
    try:
        r = requests.get(TOKEN_API_URL, params={"uid": acc["uid"], "password": acc["password"]}, timeout=20)
        r.raise_for_status()
        p = r.json()
        if p.get("status") == "success" and p.get("token"):
            return p["token"]
    except Exception:
        pass
    return None


def _read_tokens(region: str) -> List[Dict[str, str]]:
    try:
        with open(_tokens_path(region), "r", encoding="utf-8") as f:
            d = json.load(f)
        return [t for t in d if isinstance(t, dict) and t.get("token")] if isinstance(d, list) else []
    except Exception:
        return []


def regenerate_tokens(region: str) -> List[Dict[str, str]]:
    """Blocking: fetch a fresh token for every account (parallel)."""
    accounts = load_accounts(region)
    if not accounts or time.time() < _api_fail_until.get(region, 0):
        return []
    with _regen_lock:
        with ThreadPoolExecutor(max_workers=min(8, len(accounts))) as pool:
            toks = [t for t in pool.map(_fetch_token, accounts) if t]
        if toks:
            os.makedirs(DATA_DIR, exist_ok=True)
            path = _tokens_path(region)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump([{"token": t} for t in toks], f)
            os.replace(tmp, path)
            _last_regen[region] = time.time()
        else:
            # every account rejected: don't hammer the token service on every request
            _api_fail_until[region] = time.time() + 600
        return [{"token": t} for t in toks]


def get_tokens(region: str, force: bool = False) -> List[Dict[str, str]]:
    path = _tokens_path(region)
    tokens = [] if force else _read_tokens(region)
    last = _last_regen.get(region) or (os.path.getmtime(path) if os.path.exists(path) else 0)
    stale = TOKEN_REFRESH_SECONDS > 0 and (time.time() - last) >= TOKEN_REFRESH_SECONDS
    if force or not tokens or stale:
        fresh = regenerate_tokens(region)
        if fresh:
            return fresh
    return tokens


def _jwt_exp(token: str) -> float:
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        return float(json.loads(base64.urlsafe_b64decode(part)).get("exp") or 0)
    except Exception:
        return 0.0


def _pool_path(region: str) -> str:
    return os.path.join(DATA_DIR, f"pool_{region.lower()}.json")


def _pool_tokens(region: str) -> List[Dict[str, str]]:
    """Tokens of self-generated guest accounts that are still valid for at least 10 minutes."""
    try:
        with open(_pool_path(region), "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return []
    now = time.time() + 600
    return [{"token": a["token"]} for a in data if isinstance(a, dict) and a.get("token") and _jwt_exp(a["token"]) > now]


def _build_pool(region: str) -> None:
    """Blocking, runs in a background thread: create guest accounts with the built-in generator."""
    from guest_generator import AccountGenerator
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        _pool_progress[region] = f"0/{POOL_SIZE}"
        print(f"[LIKE] building {POOL_SIZE} like accounts for {region}", flush=True)
        made: List[Dict[str, str]] = []
        lock = threading.Lock()

        def one(_):
            try:
                acc = AccountGenerator.create_one(
                    region=region, prefix="LK", active_mode=True,
                    output_filename=os.path.join(DATA_DIR, f"generated_{region.lower()}.json"),
                )
            except Exception:
                acc = None
            tok = (acc or {}).get("jwt_token") or (acc or {}).get("token")
            if tok:
                with lock:
                    made.append({"uid": str(acc.get("uid")), "token": tok})
                    _pool_progress[region] = f"{len(made)}/{POOL_SIZE}"
                    print(f"[LIKE] pool {region}: {len(made)}/{POOL_SIZE} accounts ready", flush=True)
                    tmp = _pool_path(region) + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        json.dump(made, f)
                    os.replace(tmp, _pool_path(region))

        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(one, range(POOL_SIZE)))
    finally:
        _pool_building[region] = False


def _ensure_pool(region: str) -> List[Dict[str, str]]:
    toks = _pool_tokens(region)
    if len(toks) < max(3, POOL_SIZE // 3):
        with _pool_lock:
            if not _pool_building.get(region):
                _pool_building[region] = True
                threading.Thread(target=_build_pool, args=(region,), daemon=True).start()
    return toks


def pool_status(region: str) -> str:
    return _pool_progress.get(region, "0/%d" % POOL_SIZE)


def _next_batch(region: str, tokens: List[Dict[str, str]]) -> List[Dict[str, str]]:
    n = len(tokens)
    if n <= TOKEN_BATCH_SIZE:
        return list(tokens)
    start = _batch_index.get(region, 0) % n
    _batch_index[region] = (start + TOKEN_BATCH_SIZE) % n
    return (tokens + tokens)[start:start + TOKEN_BATCH_SIZE]


async def _profile(session: aiohttp.ClientSession, url: str, payload: bytes, token: str):
    h = dict(_HEADERS, Authorization=f"Bearer {token}")
    try:
        async with session.post(url, data=payload, headers=h, ssl=False, timeout=aiohttp.ClientTimeout(total=12)) as r:
            if r.status != 200:
                return None
            info = like_count_pb2.Info()
            info.ParseFromString(await r.read())
            return info.AccountInfo
    except Exception:
        return None


async def _send_like(session: aiohttp.ClientSession, url: str, payload: bytes, token: str) -> int:
    h = dict(_HEADERS, Authorization=f"Bearer {token}")
    try:
        async with session.post(url, data=payload, headers=h, ssl=False, timeout=aiohttp.ClientTimeout(total=12)) as r:
            await r.read()
            return r.status
    except Exception:
        return 0


async def send_likes(uid: str, region: str) -> Dict[str, Any]:
    region = _region(region)
    if region not in SUPPORTED_REGIONS:
        raise LikeError(f"Region {region} is not supported")
    uid = str(int(uid))
    lock = _uid_locks.setdefault(uid, asyncio.Lock())
    if lock.locked():
        raise LikeError("Likes for this UID are already being sent, wait a moment")
    async with lock:
        loop = asyncio.get_running_loop()
        tokens = await loop.run_in_executor(None, get_tokens, region)
        if not tokens:
            tokens = await loop.run_in_executor(None, _ensure_pool, region)
            if _pool_building.get(region) and len(tokens) < 5:
                raise LikeError(f"Like accounts are being prepared ({len(tokens)}/{POOL_SIZE}), try again in a few minutes")
        if not tokens:
            if _pool_building.get(region):
                raise LikeError(f"Like accounts are being prepared ({pool_status(region)}), try again in a few minutes")
            raise LikeError("No working like accounts, check the account passwords or try again later")
        like_url, profile_url = _urls(region)

        like_msg = like_pb2.like()
        like_msg.uid = int(uid)
        like_msg.region = region
        like_payload = _encrypt(like_msg.SerializeToString())
        prof_msg = uid_generator_pb2.uid_generator()
        prof_msg.krishna_ = int(uid)
        prof_msg.teamXdarks = 1
        prof_payload = _encrypt(prof_msg.SerializeToString())

        async with aiohttp.ClientSession() as session:
            probe = None
            for t in tokens[:3]:
                probe = await _profile(session, profile_url, prof_payload, t["token"])
                if probe is not None:
                    break
            if probe is None:
                # tokens may have expired: refresh once and retry
                tokens = await loop.run_in_executor(None, lambda: get_tokens(region, force=True)) or _pool_tokens(region)
                for t in tokens[:3]:
                    probe = await _profile(session, profile_url, prof_payload, t["token"])
                    if probe is not None:
                        break
            if probe is None:
                raise LikeError("Player not found or the game server rejected the request")
            before = int(probe.Likes)

            batch = _next_batch(region, tokens)
            results = await asyncio.gather(*[_send_like(session, like_url, like_payload, t["token"]) for t in batch])
            ok_sends = sum(1 for r in results if r == 200)

            after_info = await _profile(session, profile_url, prof_payload, tokens[0]["token"])
        after = int(after_info.Likes) if after_info is not None else before
        nick = (after_info.PlayerNickname if after_info is not None else probe.PlayerNickname) or "N/A"
        given = max(0, after - before)
        return {
            "uid": int(after_info.UID) if after_info is not None and after_info.UID else int(uid),
            "nickname": nick,
            "likes_before": before,
            "likes_after": after,
            "likes_given": given,
            "requests_ok": ok_sends,
            "requests_total": len(batch),
        }
