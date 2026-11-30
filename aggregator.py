#!/usr/bin/env python3
"""
节点聚合器 (全动态自主发现版):
1. 零固定依赖：完全不硬编码任何第三方死链或静态订阅。
2. 动态仓库嗅探：利用 GitHub 仓库搜索原生支持的 pushed:> 语法，动态发现全网 15 天内活跃的项目。
3. 候选文件树探测：自动探测活跃仓库中的常见配置/订阅文件、README、YAML 及 TXT。
4. 纯净代码检索：使用官方合法语法，作为动态仓库探测的有力补充。
"""

import os
import re
import base64
import json
import time
import logging
import signal
import threading
import queue
import hashlib
import ipaddress
from datetime import datetime, timedelta
from urllib.parse import quote, urlparse, parse_qs, unquote
from typing import List, Set, Dict, Any, Optional


class StrategyTimeoutError(Exception):
    """搜索策略执行超时"""


def _run_with_timeout(func, seconds: int, *args, **kwargs):
    """在指定秒数内执行函数，超时则抛出 StrategyTimeoutError"""
    result = [None]
    exc = [None]

    def target():
        try:
            result[0] = func(*args, **kwargs)
        except Exception as e:
            exc[0] = e

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(seconds)
    if t.is_alive():
        raise StrategyTimeoutError(f"{func.__name__} 超时 ({seconds}s)")
    if exc[0]:
        raise exc[0]
    return result[0]

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

try:
    import yaml
except ImportError:
    yaml = None

# ==================== 顶部全局配置区 ====================
# 动态嗅探的时间窗口（天数）：自动搜索过去 15 天内有代码提交/推送的活跃仓库
SEARCH_DAYS: int = 15

# 搜索全网活跃仓库的关键词
REPO_SEARCH_KEYWORDS: List[str] = [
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
    "节点分享"
]

# 常见包含节点的目标文件名模式（全自动动态拼接探测）
CANDIDATE_FILENAMES: Set[str] = {
    "nodes.txt", "sub.txt", "subscribe.txt", "v2ray.txt", "v2ray",
    "clash.yaml", "config.yaml", "proxies.yaml", "data.txt", "share.txt", "README.md",
    "node_list.txt", "proxy_list.txt", "list.txt", "config.json", "nodes.json",
    "proxies.json", "sub.list", "nodes.list", "proxies.list"
}

# 辅助纯代码检索关键词组（合法语法，杜绝非法参数）
CODE_SEARCH_GROUPS: List[str] = [
    'vmess:// extension:txt',
    'vless:// extension:txt',
    'trojan:// extension:txt',
    'proxies extension:yaml'
]

# 搜索引擎发现配置（策略 4：通用搜索引擎节点源发现）
SEARCH_ENGINE_BASE: str = "https://duckduckgo.com/html/"
SEARCH_ENGINE_QUERIES: List[str] = [
    "vmess:// site:github.com",
    "vless:// site:github.com",
    "trojan:// site:github.com",
    "ss:// site:github.com",
    "免费代理节点 订阅链接",
    "clash 节点分享 链接",
    "v2ray 节点 订阅",
]
SEARCH_ENGINE_TIMEOUT: int = 15
SEARCH_ENGINE_DELAY: int = 3

# Bing 搜索引擎（策略 5）
BING_SEARCH_BASE: str = "https://www.bing.com/search"
BING_SEARCH_QUERIES: List[str] = [
    "vmess:// site:github.com",
    "vless:// site:github.com",
    "trojan:// site:github.com",
    "ss:// site:pastebin.com",
    "免费 v2ray 节点 链接",
    "clash 免费订阅 链接",
    "trojan 节点 分享",
]
BING_SEARCH_TIMEOUT: int = 10
BING_SEARCH_DELAY: int = 2

# Telegram 频道 RSS（策略 6）
TELEGRAM_RSS_FEEDS: List[str] = [
    "https://rss.app/feeds/v2ray-nodes.xml",
    "https://rss.app/feeds/clash-subscription.xml",
]
TELEGRAM_RSS_TIMEOUT: int = 10

# 专门节点分享网站（策略 7）
NODE_SHARE_SITES: List[str] = [
    "https://raw.githubusercontent.com/freefq/free/master/README.md",
    "https://raw.githubusercontent.com/peeksel/free-proxy-list/master/README.md",
]
NODE_SHARE_TIMEOUT: int = 10

TIMEOUT: int = 10
DOWNLOAD_WORKERS: int = 16
RAW_OUTPUT_FILE: str = "nodes.txt"
OUTPUT_FILE: str = "sub.txt"

LINK_PATTERN = re.compile(r'(?:vmess|vless|ss|trojan|hysteria2|hy2|tuic)://[^\s<>"\'`]+', re.IGNORECASE)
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
    "test.com", "sample.com", "localhost"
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
        self.nodes_lock = threading.Lock()
        self.session = self._init_session()
        self._setup_headers()
        self.url_queue: queue.Queue = queue.Queue()
        self.should_stop = False

    def _init_session(self) -> requests.Session:
        session = requests.Session()
        retry = Retry(total=2, backoff_factor=0.5, status_forcelist=[500, 502, 503, 504], allowed_methods=["GET"])
        adapter = HTTPAdapter(max_retries=retry, pool_connections=DOWNLOAD_WORKERS, pool_maxsize=DOWNLOAD_WORKERS)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        return session

    def _setup_headers(self) -> None:
        self.session.headers.update({
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "Mozilla/5.0 (NodeFinder/5.0)",
        })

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
        while m and m[0] in ('"', "'", '<', '(', '['):
            m = m[1:]
        while m and m[-1] in ')]}>\"\',;':
            if '?' in m and m.rfind('?') > m.rfind('://'):
                if m[-1] in '\"\'':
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
                if lnk := self._build_vmess_link(item): res.append(lnk)
            elif proto in ("ss", "shadowsocks"):
                if lnk := self._build_ss_link(item): res.append(lnk)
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

    def fetch_worker(self) -> None:
        while not self.should_stop:
            try:
                url = self.url_queue.get(timeout=1)
            except queue.Empty:
                continue

            try:
                resp = self.session.get(url, timeout=TIMEOUT)
                if resp.status_code == 200:
                    c_hash = hashlib.md5(resp.content).hexdigest()
                    with self.nodes_lock:
                        if c_hash in self.content_hashes:
                            continue
                        self.content_hashes.add(c_hash)

                    new_nodes = self.extract_nodes(resp.text)
                    with self.nodes_lock:
                        for n in new_nodes:
                            h = self._get_node_hash(n)
                            if h not in self.seen_hashes:
                                self.seen_hashes.add(h)
                                self.nodes.add(n)
            except Exception:
                pass
            finally:
                self.url_queue.task_done()

    def discover_active_repositories(self) -> None:
        """核心策略 1：全网动态嗅探指定天数内有推送更新的开源仓库"""
        since_date = (datetime.utcnow() - timedelta(days=SEARCH_DAYS)).strftime("%Y-%m-%d")
        logger.info(f"【动态嗅探】开始扫描全网自 {since_date} (过去 {SEARCH_DAYS} 天) 以来更新的活跃代理仓库...")

        for keyword in REPO_SEARCH_KEYWORDS:
            if self.should_stop:
                break
            query = f"{keyword} pushed:>{since_date} fork:true"
            api = f"https://api.github.com/search/repositories?q={quote(query)}&sort=updated&order=desc&per_page=15"
            try:
                resp = self.session.get(
                    api, timeout=10,
                    headers={"Authorization": f"Bearer {self.github_token}"} if self.github_token else {},
                )
                if resp.status_code == 200:
                    repos = resp.json().get("items", [])
                    logger.info(f"关键词 [{keyword}] 命中 {len(repos)} 个活跃仓库")
                    for repo in repos:
                        default_branch = repo.get("default_branch", "main")
                        full_name = repo.get("full_name")
                        if not full_name:
                            continue

                        # 动态探测该仓库根目录下的候选文件
                        for fname in CANDIDATE_FILENAMES:
                            raw_url = f"https://raw.githubusercontent.com/{full_name}/{default_branch}/{fname}"
                            self.url_queue.put(raw_url)
                elif resp.status_code in (403, 429):
                    logger.warning("仓库 API 触发频率限制，暂停 5 秒...")
                    time.sleep(5)
            except Exception as e:
                logger.error(f"仓库扫描发生异常: {e}")
            time.sleep(1.5)

    def discover_via_code_search(self) -> None:
        """核心策略 2：纯净代码即时检索（作为动态仓库探测的辅助通道）"""
        logger.info("【代码即时检索】启动全网实时文件检索...")
        for query in CODE_SEARCH_GROUPS:
            if self.should_stop:
                break
            api = f"https://api.github.com/search/code?q={quote(query)}&sort=indexed&order=desc&per_page=20"
            try:
                resp = self.session.get(
                    api, timeout=10,
                    headers={"Authorization": f"Bearer {self.github_token}"} if self.github_token else {},
                )
                if resp.status_code == 200:
                    items = resp.json().get("items", [])
                    logger.info(f"代码搜索 [{query}] 命中 {len(items)} 个文件")
                    for it in items:
                        html = it.get("html_url")
                        if html:
                            raw = html.replace("github.com", "raw.githubusercontent.com").replace("/blob/", "/")
                            self.url_queue.put(raw)
                elif resp.status_code in (403, 429):
                    logger.warning("代码搜索 API 触发速率限制，平滑跳过")
                    break
            except Exception:
                pass
            time.sleep(2)

    def discover_via_gist_search(self) -> None:
        """核心策略 3：扫描近期公开 GitHub Gist（大量免费节点分布于此）"""
        logger.info("【Gist 公开分享扫描】启动最近公开 Gist 抓取...")
        since_iso = (datetime.utcnow() - timedelta(days=SEARCH_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        page = 1
        max_pages = 3  # 限制页数，避免耗尽 API 配额
        while page <= max_pages and not self.should_stop:
            api = f"https://api.github.com/gists/public?since={since_iso}&per_page=60&page={page}"
            try:
                resp = self.session.get(
                    api, timeout=10,
                    headers={"Authorization": f"Bearer {self.github_token}"} if self.github_token else {},
                )
                if resp.status_code == 200:
                    gists = resp.json()
                    if not gists:
                        break
                    for gist in gists:
                        if self.should_stop:
                            break
                        gist_id = gist.get("id")
                        files = gist.get("files", {})
                        for fname, finfo in files.items():
                            raw_url = finfo.get("raw_url")
                            if raw_url:
                                self.url_queue.put(raw_url)
                    logger.info(f"Gist 第 {page} 页: 发现 {len(gists)} 个公开 Gist")
                elif resp.status_code in (403, 429):
                    logger.warning("Gist API 触发速率限制，跳过 Gist 扫描")
                    break
                else:
                    logger.warning(f"Gist API 返回状态码 {resp.status_code}")
                    break
            except Exception as e:
                logger.error(f"Gist 扫描异常: {e}")
                break
            page += 1
            time.sleep(1)

    def discover_via_search_engine(self) -> None:
        """核心策略 4：通过通用搜索引擎发现节点源页面（DuckDuckGo HTML 版）"""
        logger.info("【搜索引擎节点源发现】启动搜索引擎抓取...")

        from urllib.parse import unquote, urlencode

        for query in SEARCH_ENGINE_QUERIES:
            if self.should_stop:
                break
            try:
                params = urlencode({"q": query})
                resp = self.session.get(
                    f"{SEARCH_ENGINE_BASE}?{params}",
                    timeout=SEARCH_ENGINE_TIMEOUT,
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
                        "Accept": "text/html,application/xhtml+xml",
                    },
                )
                if resp.status_code != 200:
                    logger.warning(f"搜索引擎返回状态码 {resp.status_code} (查询: {query})")
                    continue

                html = resp.text
                found_urls: List[str] = []

                # DuckDuckGo 结果链接格式: //duckduckgo.com/l/?uddg=<urlencoded>&...
                for m in re.finditer(r'uddg=([^&"<>]+)', html):
                    encoded_url = m.group(1)
                    try:
                        decoded_url = unquote(encoded_url)
                        if decoded_url.startswith(("http://", "https://")):
                            found_urls.append(decoded_url)
                    except Exception:
                        pass

                # 去重并入队
                seen_in_query: Set[str] = set()
                for u in found_urls:
                    if u not in seen_in_query:
                        seen_in_query.add(u)
                        self.url_queue.put(u)

                logger.info(f"搜索引擎查询 [{query}] 发现 {len(found_urls)} 个候选页面")
            except Exception as e:
                logger.error(f"搜索引擎查询异常 [{query}]: {e}")
            time.sleep(SEARCH_ENGINE_DELAY)

    def discover_via_bing_search(self) -> None:
        """核心策略 5：通过 Bing 搜索引擎发现节点源页面"""
        logger.info("【Bing 搜索节点源发现】启动 Bing 抓取...")

        for query in BING_SEARCH_QUERIES:
            if self.should_stop:
                break
            try:
                params = quote(query)
                resp = self.session.get(
                    f"{BING_SEARCH_BASE}?q={params}",
                    timeout=BING_SEARCH_TIMEOUT,
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
                        "Accept": "text/html,application/xhtml+xml",
                    },
                )
                if resp.status_code != 200:
                    logger.warning(f"Bing 返回状态码 {resp.status_code} (查询: {query})")
                    continue

                html = resp.text
                found_urls: List[str] = []

                # Bing 结果链接格式: <a href="https://..." target="_blank" ...>
                for m in re.finditer(r'href="(https?://[^"]+)"', html):
                    url = m.group(1)
                    # 过滤掉 Bing 自身的链接
                    if any(domain in url for domain in ("bing.com", "microsoft.com", "msn.com")):
                        continue
                    found_urls.append(url)

                # 去重并入队
                seen_in_query: Set[str] = set()
                for u in found_urls:
                    if u not in seen_in_query:
                        seen_in_query.add(u)
                        self.url_queue.put(u)

                logger.info(f"Bing 查询 [{query}] 发现 {len(found_urls)} 个候选页面")
            except Exception as e:
                logger.error(f"Bing 查询异常 [{query}]: {e}")
            time.sleep(BING_SEARCH_DELAY)

    def discover_via_telegram_rss(self) -> None:
        """核心策略 6：抓取 Telegram 频道 RSS（免费节点分享）"""
        logger.info("【Telegram RSS 节点源发现】启动 RSS 抓取...")

        for rss_url in TELEGRAM_RSS_FEEDS:
            if self.should_stop:
                break
            try:
                resp = self.session.get(
                    rss_url,
                    timeout=TELEGRAM_RSS_TIMEOUT,
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
                    },
                )
                if resp.status_code != 200:
                    logger.warning(f"Telegram RSS 返回状态码 {resp.status_code}: {rss_url}")
                    continue

                html = resp.text
                # RSS 中的节点链接可能出现在 <link>、<description> 或 <content> 标签中
                found_links = re.findall(r'(?:vmess|vless|ss|trojan|hysteria2|hy2|tuic)://[^\s<>"&]+', html)
                # 也尝试提取 <link> 标签中的节点订阅链接
                found_links += re.findall(r'<link[^>]*>([^<]+)</link>', html)

                seen_in_feed: Set[str] = set()
                for link in found_links:
                    link = link.strip()
                    if link not in seen_in_feed:
                        seen_in_feed.add(link)
                        # 如果是订阅链接（非节点协议链接），直接入队抓取
                        if not link.startswith(("vmess://", "vless://", "ss://", "trojan://", "hysteria2://", "hy2://", "tuic://")):
                            self.url_queue.put(link)
                        else:
                            # 直接是节点链接，验证后加入
                            if self._validate_link(link):
                                with self.nodes_lock:
                                    h = self._get_node_hash(link)
                                    if h not in self.seen_hashes:
                                        self.seen_hashes.add(h)
                                        self.nodes.add(link)

                logger.info(f"Telegram RSS [{rss_url}] 发现 {len(found_links)} 个链接")
            except Exception as e:
                logger.error(f"Telegram RSS 抓取异常 [{rss_url}]: {e}")
            time.sleep(SEARCH_ENGINE_DELAY)

    def discover_via_node_share_sites(self) -> None:
        """核心策略 7：抓取专门节点分享网站的节点列表页面"""
        logger.info("【节点分享网站发现】启动节点网站抓取...")

        for site_url in NODE_SHARE_SITES:
            if self.should_stop:
                break
            try:
                resp = self.session.get(
                    site_url,
                    timeout=NODE_SHARE_TIMEOUT,
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
                        "Accept": "text/html,application/xhtml+xml,text/plain,*/*",
                    },
                )
                if resp.status_code != 200:
                    logger.warning(f"节点分享网站返回状态码 {resp.status_code}: {site_url}")
                    continue

                text = resp.text
                # 提取页面中的节点协议链接
                found_links = re.findall(r'(?:vmess|vless|ss|trojan|hysteria2|hy2|tuic)://[^\s<>"&]+', text)
                # 提取 Base64 编码的订阅链接（可能在代码块中）
                found_links += re.findall(r'(?:https?://[^\s<>"&]+(?:subscribe|sub|api)[^\s<>"&]*)', text)

                seen_in_site: Set[str] = set()
                for link in found_links:
                    link = link.strip().rstrip('.,;)')
                    if link not in seen_in_site:
                        seen_in_site.add(link)
                        if link.startswith(("vmess://", "vless://", "ss://", "trojan://", "hysteria2://", "hy2://", "tuic://")):
                            # 直接是节点链接
                            if self._validate_link(link):
                                with self.nodes_lock:
                                    h = self._get_node_hash(link)
                                    if h not in self.seen_hashes:
                                        self.seen_hashes.add(h)
                                        self.nodes.add(link)
                        else:
                            # 可能是订阅链接，入队抓取
                            self.url_queue.put(link)

                logger.info(f"节点分享网站 [{site_url}] 发现 {len(found_links)} 个链接")
            except Exception as e:
                logger.error(f"节点分享网站抓取异常 [{site_url}]: {e}")
            time.sleep(SEARCH_ENGINE_DELAY)

    def run(self) -> None:
        logger.info(f"启动 {DOWNLOAD_WORKERS} 个并发解析工作线程...")
        workers = [threading.Thread(target=self.fetch_worker, daemon=True)
                   for _ in range(DOWNLOAD_WORKERS)]
        for worker in workers:
            worker.start()

        # 各策略及其超时（秒）：策略名称 -> (方法, 超时秒数)
        strategies = [
            ("动态仓库嗅探", self.discover_active_repositories, 60),
            ("代码即时检索", self.discover_via_code_search, 60),
            ("Gist 公开扫描", self.discover_via_gist_search, 30),
            ("DuckDuckGo 搜索", self.discover_via_search_engine, 60),
            ("Bing 搜索", self.discover_via_bing_search, 60),
            ("Telegram RSS", self.discover_via_telegram_rss, 30),
            ("节点分享网站", self.discover_via_node_share_sites, 30),
        ]

        for name, func, timeout_sec in strategies:
            if self.should_stop:
                break
            try:
                logger.info(f"开始执行策略: {name}")
                _run_with_timeout(func, timeout_sec)
                logger.info(f"策略完成: {name}")
            except StrategyTimeoutError as e:
                logger.warning(f"策略超时跳过: {name} ({e})")
            except Exception as e:
                logger.error(f"策略异常: {name}: {e}")

        # 等待下载队列处理完成
        logger.info("等待所有动态探测到的资源下载与解析...")
        self.url_queue.join()
        self.should_stop = True
        for worker in workers:
            worker.join()
        self.session.close()
        with self.nodes_lock:
            nodes_list = sorted(self.nodes)

        logger.info(f"=== 动态探测完成！共获取格式有效节点: {len(nodes_list)} 个 ===")
        plain = "\n".join(nodes_list) if nodes_list else ""
        with open(RAW_OUTPUT_FILE, "w", encoding="utf-8") as f:
            f.write(plain)
        with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
            f.write(base64.b64encode(plain.encode("utf-8")).decode("utf-8"))


if __name__ == "__main__":
    token = os.environ.get("GH_TOKEN")
    DynamicNodeAggregator(token).run()
