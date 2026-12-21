"""Safe-fetch remediation snippets generated for each finding's detected stack."""

from __future__ import annotations

PYTHON_SNIPPET = '''import ipaddress
import socket
from urllib.parse import urlsplit

import requests

ALLOWED_HOSTS = {"cdn.example.com"}
MAX_BYTES = 5 * 1024 * 1024


def assert_public_host(host: str, port: int) -> None:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("unresolved host")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not ip.is_global:
            raise ValueError(f"blocked address: {ip}")


def safe_fetch(url: str) -> bytes:
    u = urlsplit(url)
    if u.scheme not in {"http", "https"} or u.hostname not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    assert_public_host(u.hostname, u.port or (443 if u.scheme == "https" else 80))
    with requests.get(url, timeout=(3, 5), stream=True, allow_redirects=False) as r:
        if not (200 <= r.status_code < 300):
            raise ValueError(f"unexpected response: {r.status_code}")
        data = b""
        for chunk in r.iter_content(64 * 1024):
            data += chunk
            if len(data) > MAX_BYTES:
                raise ValueError("response too large")
        return data


# For high-assurance code, also pin the validated IP in a custom HTTPAdapter so
# the connection cannot be re-resolved to a different address (DNS rebinding).
'''

NODE_SNIPPET = '''const dns = require("node:dns");
const net = require("node:net");
const axios = require("axios");

const ALLOWED_HOSTS = new Set(["cdn.example.com"]);
const MAX_BYTES = 5 * 1024 * 1024;

function isPublicAddress(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127));
  }
  const low = ip.toLowerCase();
  return !(low === "::" || low === "::1" || low.startsWith("fc") ||
    low.startsWith("fd") || low.startsWith("fe80") || low.startsWith("::ffff:"));
}

function guardedLookup(hostname, options, callback) {
  dns.lookup(hostname, { all: true, family: options.family || 0 }, (err, addrs) => {
    if (err) return callback(err);
    if (!addrs.length || addrs.some(a => !isPublicAddress(a.address))) {
      return callback(new Error("blocked address"));
    }
    callback(null, addrs[0].address, addrs[0].family); // pin the checked IP
  });
}

async function safeFetch(url) {
  const u = new URL(url);
  if (!["http:", "https:"].includes(u.protocol) || !ALLOWED_HOSTS.has(u.hostname)) {
    throw new Error("host not allowed");
  }
  const r = await axios.get(url, {
    timeout: 5000, maxRedirects: 0, maxContentLength: MAX_BYTES,
    responseType: "arraybuffer", lookup: guardedLookup,
    validateStatus: s => s >= 200 && s < 300,
  });
  return r.data;
}
'''

GO_SNIPPET = '''package safehttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"
)

var allowedHosts = map[string]bool{"cdn.example.com": true}

var blockedCIDRs = []*net.IPNet{
	{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}, // CGNAT 100.64.0.0/10
}

type guardedDialer struct{ base *net.Dialer }

func (d guardedDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	for _, item := range ips {
		ip := item.IP
		blocked := ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
			ip.IsLinkLocalUnicast() || ip.IsMulticast()
		for _, cidr := range blockedCIDRs {
			blocked = blocked || cidr.Contains(ip)
		}
		if blocked {
			return nil, fmt.Errorf("blocked address %s", ip)
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("no address")
	}
	return d.base.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
}

func SafeClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DialContext: guardedDialer{base: &net.Dialer{Timeout: 3 * time.Second}}.DialContext,
		},
	}
}

func Fetch(ctx context.Context, raw string) (*http.Response, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "http" && u.Scheme != "https") || !allowedHosts[u.Hostname()] {
		return nil, errors.New("host not allowed")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	return SafeClient().Do(req)
}
'''

JAVA_SNIPPET = '''import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Set;

public final class SafeFetch {
    private static final Set<String> ALLOWED_HOSTS = Set.of("cdn.example.com");
    private static final int MAX_BYTES = 5 * 1024 * 1024;
    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(3))
            .build();

    public static byte[] fetch(String raw) throws Exception {
        URI uri = URI.create(raw);
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase();
        if (!(scheme.equals("http") || scheme.equals("https"))
                || uri.getHost() == null || !ALLOWED_HOSTS.contains(uri.getHost())) {
            throw new IllegalArgumentException("host not allowed");
        }
        for (InetAddress addr : InetAddress.getAllByName(uri.getHost())) {
            if (addr.isAnyLocalAddress() || addr.isLoopbackAddress()
                    || addr.isLinkLocalAddress() || addr.isSiteLocalAddress()
                    || addr.isMulticastAddress()) {
                throw new IllegalArgumentException("blocked address " + addr);
            }
        }
        HttpRequest req = HttpRequest.newBuilder(uri)
                .timeout(Duration.ofSeconds(5)).GET().build();
        HttpResponse<byte[]> resp = CLIENT.send(req, HttpResponse.BodyHandlers.ofByteArray());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300
                || resp.body().length > MAX_BYTES) {
            throw new IllegalStateException("unexpected response " + resp.statusCode());
        }
        return resp.body();
    }

    // Add CGNAT (100.64.0.0/10) and IPv6 ULA checks if your environment uses them.
    // For high-assurance code, pin the validated IP at connection time (e.g. via a
    // custom DnsResolver / SocketFactory) to prevent DNS rebinding TOCTOU races.
}
'''

TEMPLATES: dict[str, str] = {
    "python": PYTHON_SNIPPET,
    "node": NODE_SNIPPET,
    "go": GO_SNIPPET,
    "java": JAVA_SNIPPET,
}

GUIDANCE = [
    "只允许 http/https 且主机名必须在业务白名单内（不要用黑名单 + 字符串包含判断）。",
    "抓取前解析全部地址并拒绝私网、回环、链路本地、组播、未指定地址与 100.64.0.0/10；解析后固定 IP 再连接，避免 DNS 重绑定。",
    "关闭自动重定向跟随；确需跳转时每一跳都重新做同一套校验。",
    "限制超时、响应体大小和并发/重试次数，避免被当作内网探测放大器。",
]


def remediation_for(stack: str) -> str:
    return TEMPLATES.get(stack, PYTHON_SNIPPET)
