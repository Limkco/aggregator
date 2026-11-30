#!/usr/bin/env python3
"""
节点聚合器 (全动态自主发现版 - AsyncIO 重构):

1. 零固定依赖：完全不硬编码任何第三方死链或静态订阅。
2. 动态仓库嗅探：利用 GitHub 仓库搜索原生支持的 pushed:> 语法，动态发现全网活跃的项目。
3. 候选文件树探测：自动探测活跃仓库中的常见配置/订阅文件、README、YAML 及 TXT。
4. 纯净代码检索：使用官方合法语法，作为动态仓库探测的有力补充。
5. 搜索引擎节点源发现：通过通用搜索引擎发现节点源页面。
6. 全异步架构：基于 asyncio + aiohttp，与 check_active.py 保持一致。
"""

import os
import re
import base64
import json
import asyncio
import logging
import hashlib
import ipaddress
from datetime import datetime, timedelta
from urllib.parse import quote, urlparse, parse_qs, unquote
from typing import List, Set, Dict, Any, Optional

import aiohttp
import yaml

# ==================== 配置加载 ====================

_CONFIG_PATH = os.environ.get("AGGREGATOR_CONFIG", "config.yaml")


def _load_config(path: str) -> Dict[str, Any]:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


_cfg = _load_config(_CONFIG_PATH)


def _env_int(key: str, default: int) -> int:
    v = os.environ.get(key)
    if v is not None:
        try:
            return int(v)
        except ValueError:
            pass
    return default


def _env_str(key: str, default: Optional[str]) -> Optional[str]:
    return os.environ.get(key, default)


def _env_list(key: str, default: List[str]) -> List[str]:
    v = os.environ.get(key)
    if v is not None:
        return [x.strip() for x in v.split(",") if x.strip()]
    return default


# ==================== 顶部全局配置区 ====================
SEARCH_DAYS: int = _env_int("SEARCH_DAYS", _cfg.get("search_days", 15))
DOWNLOAD_WORKERS: int = _env_int("DOWNLOAD_WORKERS", _cfg.get("download_workers", 16))
TIMEOUT: int = _env_int("TIMEOUT", _cfg.get("timeout", 10))

REPO_SEARCH_KEYWORDS: List[str] = _env_list(
    "REPO_SEARCH_KEYWORDS",
    _cfg.get("repo_search_keywords", [
        "v2ray node",
        "clash subscription",
        "free vmess",
        "vless proxies",
        "hysteria2 share",
        "tuic node",
        "shadowsocks node",
        "trojan node",
        "clash 订阅",
        "v2ray 节点",
        "vless 节点",
        "trojan 节点",
        "免费节点",
        "代理订阅",
        "节点分享",
    ]),
)

CANDIDATE_FILENAMES: Set[str] = set(
    _env_list(
        "CANDIDATE_FILENAMES",
        _cfg.get("candidate_filenames", [
            "nodes.txt", "sub.txt", "subscribe.txt", "v2ray.txt", "v2ray",
            "clash.yaml", "config.yaml", "proxies.yaml", "data.txt", "share.txt", "README.md",
            "node_list.txt", "proxy_list.txt", "list.txt", "config.json", "nodes.json",
            "proxies.json", "sub.list", "nodes.list", "proxies.list",
        ]),
    )
)

CODE_SEARCH_GROUPS: List[str] = _env_list(
    "CODE_SEARCH_GROUPS",
    _cfg.get("code_search_groups", [
        "vmess:// extension:txt",
        "vless:// extension:txt",
        "trojan:// extension:txt",
        "proxies extension:yaml",
    ]),
)

SEARCH_ENGINE_BASE: str = _env_str(
    "SEARCH_ENGINE_BASE",
    _cfg.get("search_engine_base", "https://duckduckgo.com/html/"),
) or "https://duckduckgo.com/html/"

SEARCH_ENGINE_QUERIES: List[str] = _env_list(
    "SEARCH_ENGINE_QUERIES",
    _cfg.get("search_engine_queries", [
        "vmess:// site:github.com",
        "vless:// site:github.com",
        "trojan:// site:github.com",
        "ss:// site:github.com",
        "免费代理节点 订阅链接",
        "clash 节点分享 链接",
        "v2ray 节点 订阅",
    ]),
)

SEARCH_ENGINE_TIMEOUT: int = _env_int(
    "SEARCH_ENGINE_TIMEOUT", _cfg.get("search_engine_timeout", 15)
)
SEARCH_ENGINE_DELAY: int = _env_int(
    "SEARCH_ENGINE_DELAY", _cfg.get("search_engine_delay", 3)
)

RAW_OUTPUT_FILE: str = _env_str(
    "RAW_OUTPUT_FILE", _cfg.get("raw_output_file", "nodes.txt")
) or "nodes.txt"
OUTPUT_FILE: str = _env_str(
    "OUTPUT_FILE", _cfg.get("output_file", "sub.txt")
) or "sub.txt"

LINK_PATTERN = re.compile(r'(?:vmess|vless|ss|trojan|hysteria2|hy2|tuic)://[^\s<>"`]+', re.IGNORECASE)
UUID_PATTERN = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')

RESERVED_NETS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

FAKE_DOMAINS = {
    "example.com", "yourdomain.com", "mydomain.com", "domain.com",
    "test.com", "sample.com", "localhost",
}

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(levelname)s - %(message)s", datefmt="%H:%M:%S")
logger = logging.getLogger(__name__)


def is_invalid_host(host: str) -> bool:
    """拦截内网保留地址与常见模板虚假域名"""
    if not host:
        return True
    host = host.strip().lower()
    if host in FAKE_DOMAINS or host.endswith(".local") or host.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return any(ip in net for net in RESERVED_NETS)
    except ValueError:
        return False


class DynamicNodeAggregator:
    def __init__(self, token: Optional[str]):
        self.github_token = token
        self.nodes: Set[str] = set()
        self.seen_hashes: Set[str] = set()
        self.content_hashes: Set[str] = set()
        self.session: Optional[aiohttp.ClientSession] = None
        self.url_queue: asyncio.Queue = asyncio.Queue()
        self.should_stop = False

    async def __aenter__(self):
        connector = aiohttp.TCPConnector(limit=DOWNLOAD_WORKERS, limit_per_host=DOWNLOAD_WORKERS)
        timeout = aiohttp.ClientTimeout(total=TIMEOUT)
        self.session = aiohttp.ClientSession(connector=connector, timeout=timeout)
        self.session.headers.update({
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "Mozilla/5.0 (NodeFinder/5.0)",
        })
        return self

    async def __aexit__(self, exc_type, exc, tb):
        if self.session:
            await self.session.close()

    def _auth_headers(self) -> Dict[str, str]:
        if self.github_token:
            return {"Authorization": f"Bearer {self.github_token}"}
        return {}

    def safe_base64_decode(self, text: str) -> Optional[str]:
        if not text:
            return None
        text = text.strip().replace(" ", "").replace("\n", "").replace("\r", "")
        text = unquote(text).replace("-", "+").replace("_", "/")
        pad = len(text) % 4
        if pad:
            text += "=" * (4 - pad)
        try:
            return base64.b64decode(text).decode("utf-8", errors="ignore")
        except Exception:
            return None

    def _get_node_hash(self, link: str) -> str:
        try:
            proto, rest = link.split("://", 1)
            core = rest.split("#")[0]
            if proto.lower() == "vmess":
                decoded = self.safe_base64_decode(core)
                if decoded:
                    conf = json.loads(decoded)
                    conf.pop("ps", None)
                    core = json.dumps(conf, sort_keys=True)
            return hashlib.md5(f"{proto.lower()}://{core}".encode()).hexdigest()
        except Exception:
            return hashlib.md5(link.encode()).hexdigest()

    def _clean_link(self, raw: str) -> str:
        m = raw.strip()
        while m and m[0] in ('"', "'", "<", "(", "["):
            m = m[1:]
        while m and m[-1] in ')]}>"\'.,;:':
            if "?" in m and m.rfind("?") > m.rfind("://"):
                if m[-1] in '"\'':
                    m = m[:-1]
                    continue
                break
            m = m[:-1]
        return m

    def _validate_link(self, link: str) -> bool:
        if len(link) < 20 or "://" not in link:
            return False
        try:
            proto, rest = link.split("://", 1)
            proto = proto.lower()
            if proto == "vmess":
                conf_str = self.safe_base64_decode(rest.split("#")[0])
                if not conf_str:
                    return False
                c = json.loads(conf_str)
                host = str(c.get("add", "")).strip()
                port = int(c.get("port", 0))
                uid = str(c.get("id", "")).strip()
                if not (1 <= port <= 65535) or is_invalid_host(host):
                    return False
                if not UUID_PATTERN.match(uid) or uid.startswith("00000000"):
                    return False
            else:
                p = urlparse(link)
                if not p.hostname or not p.port or not (1 <= p.port <= 65535):
                    return False
                if is_invalid_host(p.hostname):
                    return False
            return True
        except Exception:
            return False

    def _build_vmess_link(self, config: Dict[str, Any]) -> Optional[str]:
        try:
            server = str(config.get("server", "")).strip()
            port = int(config.get("port", 0))
            uuid_val = str(config.get("uuid", "")).strip()
            if not (1 <= port <= 65535) or is_invalid_host(server):
                return None
            if not UUID_PATTERN.match(uuid_val) or uuid_val.startswith("00000000"):
                return None
            v = {
                "v": "2", "ps": str(config.get("name", "vmess")),
                "add": server, "port": str(port), "id": uuid_val,
                "aid": str(config.get("alterId", 0)), "scy": str(config.get("cipher", "auto")),
                "net": str(config.get("network", "tcp")), "type": str(config.get("type", "none")),
                "host": str(config.get("servername") or config.get("ws-opts", {}).get("headers", {}).get("Host", "")),
                "path": str(config.get("ws-path") or config.get("ws-opts", {}).get("path", "")),
                "tls": "tls" if config.get("tls") else "",
            }
            return "vmess://" + base64.b64encode(json.dumps(v).encode("utf-8")).decode("utf-8")
        except Exception:
            return None

    def _build_ss_link(self, config: Dict[str, Any]) -> Optional[str]:
        try:
            server = str(config.get("server", "")).strip()
            port = int(config.get("port", 0))
            password = str(config.get("password", "")).strip()
            method = str(config.get("cipher", "")).strip()
            if not (1 <= port <= 65535) or is_invalid_host(server) or not password or not method:
                return None
            user = base64.b64encode(f"{method}:{password}".encode("utf-8")).decode("utf-8").strip()
            authority = f"[{server}]" if ":" in server else server
            return f"ss://{user}@{authority}:{port}#{quote(str(config.get('name', 'ss')))}"
        except Exception:
            return None

    def _extract_from_structured(self, data: Any) -> List[str]:
        proxies = data.get("proxies", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        res = []
        for item in proxies:
            if not isinstance(item, dict):
                continue
            proto = str(item.get("type", "")).lower()
            if proto == "vmess":
                if lnk := self._build_vmess_link(item):
                    res.append(lnk)
            elif proto in ("ss", "shadowsocks"):
                if lnk := self._build_ss_link(item):
                    res.append(lnk)
        return res

    def extract_nodes(self, text: str) -> List[str]:
        if not text:
            return []
        found: List[str] = []
        stripped = text.strip()

        # 尝试结构化解析 (Clash YAML / JSON)
        if stripped.startswith(('{', '[')):
            try:
                found.extend(self._extract_from_structured(json.loads(stripped)))
            except Exception:
                pass
        if not found and yaml and ("proxies:" in stripped):
            try:
                found.extend(self._extract_from_structured(yaml.safe_load(stripped)))
            except Exception:
                pass

        # 正则扫描明文链接
        clean_text = text.replace('&amp;', '&').replace('\\/', '/')
        for m in LINK_PATTERN.findall(clean_text):
            c = self._clean_link(m)
            if self._validate_link(c):
                found.append(c)

        # Base64 解码扫描
        decoded = self.safe_base64_decode(text)
        if decoded:
            for m in LINK_PATTERN.findall(decoded):
                c = self._clean_link(m)
                if self._validate_link(c):
                    found.append(c)

        return found

    async def _fetch(self, url: str) -> Optional[str]:
        """异步获取页面内容，返回文本或 None"""
        try:
            async with self.session.get(url, timeout=aiohttp.ClientTimeout(total=TIMEOUT)) as resp:
                if resp.status == 200:
                    return await resp.text()
                if resp.status in (403, 429):
                    reset = resp.headers.get("X-RateLimit-Reset")
                    if reset:
                        try:
                            wait = max(0, int(reset) - int(datetime.utcnow().timestamp()))
                            logger.warning(f"API 触发频率限制，需等待 {wait}s: {url[:80]}")
                        except ValueError:
                            logger.warning(f"API 触发频率限制: {url[:80]}")
                    else:
                        logger.warning(f"API 返回状态码 {resp.status}: {url[:80]}")
                else:
                    logger.debug(f"非 200 响应 {resp.status}: {url[:80]}")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.debug(f"获取异常 {url[:80]}: {e}")
        return None

    async def fetch_worker(self, worker_id: int) -> None:
        """异步下载解析工作协程"""
        while not self.should_stop:
            try:
                url = await asyncio.wait_for(self.url_queue.get(), timeout=1.0)
            except asyncio.TimeoutError:
                continue

            try:
                text = await self._fetch(url)
                if text is None:
                    continue

                c_hash = hashlib.md5(text.encode("utf-8", errors="ignore")).hexdigest()
                if c_hash in self.content_hashes:
                    self.url_queue.task_done()
                    continue
                self.content_hashes.add(c_hash)

                new_nodes = self.extract_nodes(text)
                for n in new_nodes:
                    h = self._get_node_hash(n)
                    if h not in self.seen_hashes:
                        self.seen_hashes.add(h)
                        self.nodes.add(n)
            except Exception:
                pass
            finally:
                self.url_queue.task_done()

    async def discover_active_repositories(self) -> None:
        """核心策略 1：全网动态嗅探指定天数内有推送更新的开源仓库"""
        since_date = (datetime.utcnow() - timedelta(days=SEARCH_DAYS)).strftime("%Y-%m-%d")
        logger.info(f"【动态嗅探】开始扫描全网自 {since_date} (过去 {SEARCH_DAYS} 天) 以来更新的活跃代理仓库...")

        for keyword in REPO_SEARCH_KEYWORDS:
            if self.should_stop:
                break
            query = f"{keyword} pushed:>{since_date} fork:true"
            api = f"https://api.github.com/search/repositories?q={quote(query)}&sort=updated&order=desc&per_page=15"
            try:
                text = await self._fetch(api)
                if text is None:
                    await asyncio.sleep(1.5)
                    continue

                data = json.loads(text)
                repos = data.get("items", [])
                logger.info(f"关键词 [{keyword}] 命中 {len(repos)} 个活跃仓库")
                for repo in repos:
                    default_branch = repo.get("default_branch", "main")
                    full_name = repo.get("full_name")
                    if not full_name:
                        continue
                    for fname in CANDIDATE_FILENAMES:
                        raw_url = f"https://raw.githubusercontent.com/{full_name}/{default_branch}/{fname}"
                        await self.url_queue.put(raw_url)
            except Exception as e:
                logger.error(f"仓库扫描发生异常: {e}")
            await asyncio.sleep(1.5)

    async def discover_via_code_search(self) -> None:
        """核心策略 2：纯净代码即时检索（作为动态仓库探测的辅助通道）"""
        logger.info("【代码即时检索】启动全网实时文件检索...")
        for query in CODE_SEARCH_GROUPS:
            if self.should_stop:
                break
            api = f"https://api.github.com/search/code?q={quote(query)}&sort=indexed&order=desc&per_page=20"
            try:
                text = await self._fetch(api)
                if text is None:
                    await asyncio.sleep(2)
                    continue

                data = json.loads(text)
                items = data.get("items", [])
                logger.info(f"代码搜索 [{query}] 命中 {len(items)} 个文件")
                for it in items:
                    html = it.get("html_url")
                    if html:
                        raw = html.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/")
                        await self.url_queue.put(raw)
            except Exception:
                pass
            await asyncio.sleep(2)

    async def discover_via_gist_search(self) -> None:
        """核心策略 3：扫描近期公开 GitHub Gist（大量免费节点分布于此）"""
        logger.info("【Gist 公开分享扫描】启动最近公开 Gist 抓取...")
        since_iso = (datetime.utcnow() - timedelta(days=SEARCH_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        page = 1
        max_pages = 3
        while page <= max_pages and not self.should_stop:
            api = f"https://api.github.com/gists/public?since={since_iso}&per_page=60&page={page}"
            try:
                text = await self._fetch(api)
                if text is None:
                    break

                gists = json.loads(text)
                if not gists:
                    break
                for gist in gists:
                    if self.should_stop:
                        break
                    files = gist.get("files", {})
                    for finfo in files.values():
                        raw_url = finfo.get("raw_url")
                        if raw_url:
                            await self.url_queue.put(raw_url)
                logger.info(f"Gist 第 {page} 页: 发现 {len(gists)} 个公开 Gist")
            except Exception as e:
                logger.error(f"Gist 扫描异常: {e}")
                break
            page += 1
            await asyncio.sleep(1)

    async def discover_via_search_engine(self) -> None:
        """核心策略 4：通过通用搜索引擎发现节点源页面（DuckDuckGo HTML 版）"""
        logger.info("【搜索引擎节点源发现】启动搜索引擎抓取...")

        for query in SEARCH_ENGINE_QUERIES:
            if self.should_stop:
                break
            try:
                params = quote(query)
                resp_text = await self._fetch(f"{SEARCH_ENGINE_BASE}?q={params}")
                if resp_text is None:
                    await asyncio.sleep(SEARCH_ENGINE_DELAY)
                    continue

                found_urls: List[str] = []
                for m in re.finditer(r'uddg=([^&"<>]+)', resp_text):
                    encoded_url = m.group(1)
                    try:
                        decoded_url = unquote(encoded_url)
                        if decoded_url.startswith(("http://", "https://")):
                            found_urls.append(decoded_url)
                    except Exception:
                        pass

                seen_in_query: Set[str] = set()
                for u in found_urls:
                    if u not in seen_in_query:
                        seen_in_query.add(u)
                        await self.url_queue.put(u)

                logger.info(f"搜索引擎查询 [{query}] 发现 {len(found_urls)} 个候选页面")
            except Exception as e:
                logger.error(f"搜索引擎查询异常 [{query}]: {e}")
            await asyncio.sleep(SEARCH_ENGINE_DELAY)

    async def run(self) -> None:
        logger.info(f"启动 {DOWNLOAD_WORKERS} 个并发解析工作协程...")
        workers = [asyncio.create_task(self.fetch_worker(i)) for i in range(DOWNLOAD_WORKERS)]

        # 并发执行 4 条发现策略
        discover_tasks = [
            asyncio.create_task(self.discover_active_repositories()),
            asyncio.create_task(self.discover_via_code_search()),
            asyncio.create_task(self.discover_via_gist_search()),
            asyncio.create_task(self.discover_via_search_engine()),
        ]

        # 等待所有发现策略完成
        await asyncio.gather(*discover_tasks, return_exceptions=True)

        # 等待队列中所有 URL 处理完成
        logger.info("等待所有动态探测到的资源下载与解析...")
        await self.url_queue.join()

        self.should_stop = True
        for w in workers:
            w.cancel()
        await asyncio.gather(*workers, return_exceptions=True)

        nodes_list = sorted(self.nodes)
        logger.info(f"=== 动态探测完成！共获取格式有效节点: {len(nodes_list)} 个 ===")
        plain = "\n".join(nodes_list) if nodes_list else ""
        with open(RAW_OUTPUT_FILE, "w", encoding="utf-8") as f:
            f.write(plain)
        with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
            f.write(base64.b64encode(plain.encode("utf-8")).decode("utf-8"))


async def main_async() -> None:
    token = os.environ.get("GH_TOKEN")
    async with DynamicNodeAggregator(token) as agg:
        await agg.run()


if __name__ == "__main__":
    asyncio.run(main_async())
