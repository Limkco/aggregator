#!/usr/bin/env python3
"""
节点指纹合并器：规范化节点，防止重复并剔除畸形链接。
支持合并当前分支上一期 result/nodes.txt 以及配置中指定的更多历史分支节点。
"""

import os
import json
import base64
import hashlib
import logging
from urllib.parse import urlparse, parse_qs

try:
    import yaml
except ImportError:
    yaml = None

INPUT_RAW = "nodes.txt"
INPUT_PREV = "previous_nodes.txt"
OUTPUT_FILE = "nodes.txt"

CONFIG_PATH = os.environ.get("AGGREGATOR_CONFIG", "config.yaml")


def _load_config(path: str) -> dict:
    if not os.path.exists(path) or yaml is None:
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


_cfg = _load_config(CONFIG_PATH)

# 要合并的历史分支列表（除了当前分支上一期之外）
HISTORY_BRANCHES: list = _cfg.get("history_branches", ["main", "master"])
# 每个历史分支最多保留节点数
MAX_HISTORY_NODES: int = _cfg.get("max_history_nodes", 2000)

# GitHub 仓库信息（用于从其他分支下载 result/nodes.txt）
GITHUB_REPO = os.environ.get("GITHUB_REPOSITORY", "")
GITHUB_TOKEN = os.environ.get("GH_TOKEN", "")

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s", datefmt="%H:%M:%S")
logger = logging.getLogger(__name__)


def safe_b64decode(text: str) -> str | None:
    if not text:
        return None
    text = text.strip().replace("-", "+").replace("_", "/")
    pad = len(text) % 4
    if pad:
        text += "=" * (4 - pad)
    try:
        return base64.b64decode(text).decode("utf-8", errors="ignore")
    except Exception:
        return None


def get_node_hash(link: str) -> str:
    link = link.strip()
    if "://" not in link:
        return hashlib.md5(link.encode()).hexdigest()

    try:
        protocol, rest = link.split("://", 1)
        protocol = protocol.lower()
        core = rest.split("#")[0]
        sni = None

        if protocol == "vmess":
            decoded = safe_b64decode(core)
            if decoded:
                conf = json.loads(decoded)
                sni = conf.get("sni") or conf.get("host") or conf.get("add")
                conf.pop("ps", None)
                core = json.dumps(conf, sort_keys=True)
        else:
            parsed = urlparse(link)
            qs = parse_qs(parsed.query)
            sni = (qs.get("sni") or qs.get("peer") or [parsed.hostname])[0]

        feature_str = f"{protocol}://{core}" + (f"?sni={sni}" if sni else "")
        return hashlib.md5(feature_str.encode()).hexdigest()
    except Exception:
        return hashlib.md5(link.encode()).hexdigest()


def _download_history_nodes(branch: str) -> list[str]:
    """从指定分支的 result/nodes.txt 下载历史节点"""
    if not GITHUB_REPO:
        logger.warning("未设置 GITHUB_REPOSITORY 环境变量，跳过历史分支节点下载")
        return []

    raw_url = f"https://raw.githubusercontent.com/{GITHUB_REPO}/{branch}/result/nodes.txt"
    headers = {"Authorization": f"Bearer {GITHUB_TOKEN}"} if GITHUB_TOKEN else {}

    import urllib.request
    try:
        req = urllib.request.Request(raw_url, headers=headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status == 200:
                data = resp.read().decode("utf-8", errors="ignore")
                lines = [ln.strip() for ln in data.splitlines() if len(ln.strip()) > 15 and "://" in ln]
                logger.info(f"从分支 [{branch}] 下载到 {len(lines)} 个历史节点")
                return lines[:MAX_HISTORY_NODES]
    except Exception as e:
        logger.warning(f"从分支 [{branch}] 下载历史节点失败: {e}")
    return []


def main() -> None:
    seen: set[str] = set()
    unique: list[str] = []

    # 1. 优先合并当前新检测存活的节点
    files = [INPUT_RAW]
    if os.path.exists(INPUT_PREV):
        files.append(INPUT_PREV)

    for path in files:
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8-sig") as f:
            for line in f:
                link = line.strip()
                if len(link) < 15 or "://" not in link:
                    continue
                h = get_node_hash(link)
                if h not in seen:
                    seen.add(h)
                    unique.append(link)

    # 2. 合并配置中指定的更多历史分支节点
    if HISTORY_BRANCHES:
        logger.info(f"开始合并历史分支节点: {HISTORY_BRANCHES}")
        for branch in HISTORY_BRANCHES:
            history_nodes = _download_history_nodes(branch)
            for link in history_nodes:
                h = get_node_hash(link)
                if h not in seen:
                    seen.add(h)
                    unique.append(link)

    print(f"合并去重后保留核心节点: {len(unique)}")
    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(unique))


if __name__ == "__main__":
    main()
