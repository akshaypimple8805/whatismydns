(() => {
  "use strict";

  const consoleEl = document.getElementById("dnsConsole");
  if (!consoleEl) return;

  const RTYPE_MAP = {
    A: 1,
    NS: 2,
    CNAME: 5,
    SOA: 6,
    PTR: 12,
    MX: 15,
    TXT: 16,
    AAAA: 28,
    CAA: 257
  };

  const RTYPE_NAMES = Object.fromEntries(Object.entries(RTYPE_MAP).map(([k, v]) => [v, k]));

  const PROVIDER_SIGNATURES = [
    { match: /cloudflare/i, prefixes: ["1.1.1.", "1.0.0.", "172.68.", "172.69.", "172.70.", "162.158.", "104.28."], label: "Cloudflare DNS (1.1.1.1)" },
    { match: /google/i, prefixes: ["8.8.8.", "8.8.4.", "74.125.", "172.217.", "172.253.", "209.85."], label: "Google Public DNS (8.8.8.8)" },
    { match: /quad9|packet clearing/i, prefixes: ["9.9.9.", "149.112."], label: "Quad9 Security DNS (9.9.9.9)" },
    { match: /adguard/i, prefixes: ["94.140."], label: "AdGuard DNS (94.140.14.14)" },
    { match: /nextdns/i, prefixes: ["45.90."], label: "NextDNS" },
    { match: /control\s*d|windscribe/i, prefixes: ["76.76.2.", "76.76.10."], label: "Control D" },
    { match: /opendns|cisco/i, prefixes: ["208.67.222.", "208.67.220."], label: "OpenDNS (Cisco)" },
    { match: /cleanbrowsing/i, prefixes: ["185.228."], label: "CleanBrowsing" },
    { match: /mullvad/i, prefixes: ["194.242."], label: "Mullvad DNS" }
  ];

  const state = {
    clientIp: "",
    clientLoc: "",
    clientColo: "",
    clientWarp: "",
    activeDns: null,
    probes: [],
    webrtc: { checked: false, status: "Pending", localIps: [], publicIps: [], mdnsHosts: [] },
    lastLookupJson: null,
    lookupInitialized: false,
    propInitialized: false,
    reverseInitialized: false
  };

  function $(id) {
    return document.getElementById(id);
  }

  function cleanDomain(raw) {
    let val = String(raw || "").trim().toLowerCase();
    val = val.replace(/^https?:\/\//, "");
    val = val.split("/")[0].split("?")[0].split("#")[0];
    val = val.replace(/:\d+$/, "").replace(/\.+$/, "");
    if (!val || !/^[a-z0-9._-]+$/.test(val)) return "";
    return val;
  }

  function classifyProvider(geo, ip) {
    const g = String(geo || "");
    const addr = String(ip || "");
    for (const sig of PROVIDER_SIGNATURES) {
      if (sig.match.test(g) || sig.prefixes.some((p) => addr.startsWith(p))) {
        return { name: sig.label, isPublic: true };
      }
    }
    return { name: g ? `ISP / Local (${g})` : "ISP / Local Recursive DNS", isPublic: false };
  }

  async function fetchWithTimeout(url, options = {}, timeoutMs = 4500) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    const t0 = performance.now();
    try {
      const res = await fetch(url, { ...options, signal: ctrl.signal, cache: "no-store" });
      const ms = Math.round(performance.now() - t0);
      return { res, ms };
    } finally {
      clearTimeout(timer);
    }
  }

  // RFC 8484 Wireformat DNS Query Encoder & Decoder
  function encodeDnsWireQuery(domain, rtypeCode) {
    const labels = domain.replace(/\.+$/, "").split(".").filter(Boolean);
    const qnameBytes = [];
    for (const lbl of labels) {
      const enc = new TextEncoder().encode(lbl);
      qnameBytes.push(enc.length);
      for (const b of enc) qnameBytes.push(b);
    }
    qnameBytes.push(0);

    const pkt = new Uint8Array(12 + qnameBytes.length + 4);
    const view = new DataView(pkt.buffer);
    view.setUint16(0, Math.floor(Math.random() * 65535));
    view.setUint16(2, 0x0100); // RD=1
    view.setUint16(4, 1); // QDCOUNT=1
    pkt.set(qnameBytes, 12);
    const qOff = 12 + qnameBytes.length;
    view.setUint16(qOff, rtypeCode);
    view.setUint16(qOff + 2, 1); // IN

    let bin = "";
    for (let i = 0; i < pkt.length; i++) bin += String.fromCharCode(pkt[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function readDnsName(buf, offset) {
    const view = new Uint8Array(buf);
    const labels = [];
    let pos = offset;
    let jumped = false;
    let endOffset = offset;
    let safety = 0;

    while (pos < view.length && safety < 64) {
      safety++;
      const len = view[pos];
      if (len === 0) {
        if (!jumped) endOffset = pos + 1;
        break;
      }
      if ((len & 0xc0) === 0xc0) {
        const ptr = ((len & 0x3f) << 8) | view[pos + 1];
        if (!jumped) endOffset = pos + 2;
        pos = ptr;
        jumped = true;
        continue;
      }
      pos += 1;
      const slice = view.slice(pos, pos + len);
      labels.push(new TextDecoder().decode(slice));
      pos += len;
    }
    return { name: labels.join(".") + ".", nextOffset: endOffset };
  }

  function decodeDnsWireResponse(buf) {
    const view = new DataView(buf);
    const bytes = new Uint8Array(buf);
    const flags = view.getUint16(2);
    const rcode = flags & 0x0f;
    const ad = Boolean(flags & 0x0020);
    const qdCount = view.getUint16(4);
    const anCount = view.getUint16(6);

    let offset = 12;
    for (let i = 0; i < qdCount; i++) {
      const q = readDnsName(buf, offset);
      offset = q.nextOffset + 4;
    }

    const answers = [];
    for (let i = 0; i < anCount && offset < bytes.length; i++) {
      const rr = readDnsName(buf, offset);
      offset = rr.nextOffset;
      if (offset + 10 > bytes.length) break;
      const type = view.getUint16(offset);
      const ttl = view.getUint32(offset + 4);
      const rdLen = view.getUint16(offset + 8);
      offset += 10;
      const rdEnd = Math.min(offset + rdLen, bytes.length);
      let data = "";

      if (type === 1 && rdLen === 4) {
        data = `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
      } else if (type === 28 && rdLen === 16) {
        const parts = [];
        for (let p = 0; p < 16; p += 2) parts.push(view.getUint16(offset + p).toString(16));
        data = parts.join(":");
      } else if (type === 2 || type === 5 || type === 12) {
        data = readDnsName(buf, offset).name;
      } else if (type === 15 && rdLen > 2) {
        const pref = view.getUint16(offset);
        const ex = readDnsName(buf, offset + 2).name;
        data = `${pref} ${ex}`;
      } else if (type === 16) {
        const chunks = [];
        let tp = offset;
        while (tp < rdEnd) {
          const slen = bytes[tp++];
          chunks.push(new TextDecoder().decode(bytes.slice(tp, Math.min(tp + slen, rdEnd))));
          tp += slen;
        }
        data = chunks.join("");
      } else {
        data = `[${rdLen} bytes]`;
      }

      answers.push({ name: rr.name, type, TTL: ttl, data });
      offset = rdEnd;
    }

    return { Status: rcode, AD: ad, Answer: answers };
  }

  async function queryDohJson(endpoint, domain, rtype) {
    const url = `${endpoint}?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(rtype)}`;
    const { res, ms } = await fetchWithTimeout(url, {
      mode: "cors",
      headers: { Accept: "application/dns-json" }
    }, 5000);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const json = await res.json();
    return { json, ms };
  }

  async function queryDohWire(endpoint, domain, rtype) {
    const code = RTYPE_MAP[rtype] || 1;
    const wire = encodeDnsWireQuery(domain, code);
    const sep = endpoint.includes("?") ? "&" : "?";
    const url = `${endpoint}${sep}dns=${wire}`;
    const { res, ms } = await fetchWithTimeout(url, {
      mode: "cors",
      headers: { Accept: "application/dns-message" }
    }, 5000);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const buf = await res.arrayBuffer();
    return { json: decodeDnsWireResponse(buf), ms };
  }

  function copyText(btn, text) {
    const finish = () => {
      if (!btn) return;
      const orig = btn.textContent;
      btn.textContent = "Copied!";
      btn.disabled = true;
      setTimeout(() => {
        btn.textContent = orig;
        btn.disabled = false;
      }, 1600);
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(finish).catch(() => fallbackCopy(text, finish));
    } else {
      fallbackCopy(text, finish);
    }
  }

  function fallbackCopy(text, cb) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_) {}
    document.body.removeChild(ta);
    cb();
  }

  /* =========================================================
     TAB 1: ACTIVE RESOLVER & DNS / WEBRTC LEAK CHECK
  ========================================================= */
  async function detectClientIp() {
    try {
      const { res } = await fetchWithTimeout("https://one.one.one.one/cdn-cgi/trace", { mode: "cors" }, 3500);
      if (res.ok) {
        const txt = await res.text();
        const map = {};
        txt.split("\n").forEach((line) => {
          const idx = line.indexOf("=");
          if (idx > 0) map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
        });
        if (map.ip) {
          state.clientIp = map.ip;
          state.clientLoc = map.loc || "";
          state.clientColo = map.colo || "";
          state.clientWarp = map.warp || "";
          return;
        }
      }
    } catch (_) {}

    try {
      const { res } = await fetchWithTimeout("https://api.ipify.org?format=json", { mode: "cors" }, 3500);
      if (res.ok) {
        const j = await res.json();
        if (j && j.ip) state.clientIp = j.ip;
      }
    } catch (_) {}
  }

  async function runSingleEdnsProbe(idx) {
    const url = `https://edns.ip-api.com/json?n=${idx}&ts=${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    const { res, ms } = await fetchWithTimeout(url, { mode: "cors" }, 5000);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const dnsIp = data && data.dns ? data.dns.ip || "" : "";
    const dnsGeo = data && data.dns ? data.dns.geo || "" : "";
    const ednsIp = data && data.edns ? data.edns.ip || "" : "";
    const ednsGeo = data && data.edns ? data.edns.geo || "" : "";
    const cls = classifyProvider(dnsGeo, dnsIp);
    return {
      probe: idx + 1,
      dnsIp,
      dnsGeo,
      provider: cls.name,
      isPublic: cls.isPublic,
      ednsIp,
      ednsGeo,
      ms
    };
  }

  function probeWebRtcIce(timeoutMs = 1800) {
    return new Promise((resolve) => {
      const RTCPeer = window.RTCPeerConnection || window.webkitRTCPeerConnection;
      if (!RTCPeer) {
        resolve({ checked: true, status: "Unsupported", localIps: [], publicIps: [], mdnsHosts: [] });
        return;
      }

      const localSet = new Set();
      const publicSet = new Set();
      const mdnsSet = new Set();
      let pc = null;
      let done = false;

      const finish = () => {
        if (done) return;
        done = true;
        try { if (pc) pc.close(); } catch (_) {}
        const status = publicSet.size > 0
          ? "Public IP Exposed"
          : localSet.size > 0
            ? "Local LAN IP Exposed"
            : "No Public Leak Detected";
        resolve({
          checked: true,
          status,
          localIps: Array.from(localSet),
          publicIps: Array.from(publicSet),
          mdnsHosts: Array.from(mdnsSet)
        });
      };

      const timer = setTimeout(finish, timeoutMs);

      try {
        pc = new RTCPeer({ iceServers: [{ urls: "stun:stun.l.google.com:19302" }] });
        pc.createDataChannel("dns_probe");
        pc.onicecandidate = (ev) => {
          if (!ev || !ev.candidate || !ev.candidate.candidate) {
            if (pc.iceGatheringState === "complete") {
              clearTimeout(timer);
              finish();
            }
            return;
          }
          const cand = ev.candidate.candidate;
          const mdnsMatch = cand.match(/([a-z0-9-]+\.local)/i);
          if (mdnsMatch) mdnsSet.add(mdnsMatch[1]);

          const ipv4Match = cand.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
          if (ipv4Match) {
            const ip = ipv4Match[1];
            if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.)/.test(ip)) {
              localSet.add(ip);
            } else if (ip !== "0.0.0.0") {
              publicSet.add(ip);
            }
          }

          const ipv6Match = cand.match(/\b([0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7})\b/i);
          if (ipv6Match && ipv6Match[1].includes(":") && !ipv6Match[1].startsWith("fe80")) {
            publicSet.add(ipv6Match[1]);
          }
        };
        pc.createOffer()
          .then((offer) => pc.setLocalDescription(offer))
          .catch(() => {
            clearTimeout(timer);
            finish();
          });
      } catch (_) {
        clearTimeout(timer);
        finish();
      }
    });
  }

  function renderDnsOverview() {
    const resolverIpEl = $("resolverIpVal");
    const resolverOrgEl = $("resolverOrgVal");
    const resolverGeoEl = $("resolverGeoSub");
    const clientIpEl = $("clientIpVal");
    const clientLocEl = $("clientLocSub");
    const ednsEl = $("ednsSubnetVal");
    const ednsSubEl = $("ednsGeoSub");
    const badgeEl = $("leakVerdictBadge");
    const bannerEl = $("leakVerdictBanner");
    const tbody = $("resolverProbeBody");
    const webrtcStatusEl = $("webrtcStatusVal");
    const webrtcIpsEl = $("webrtcIpsVal");

    const probes = state.probes;
    if (!probes.length) return;
    const latest = probes[0];

    if (resolverIpEl) resolverIpEl.textContent = latest.dnsIp || "Unknown";
    if (resolverOrgEl) resolverOrgEl.textContent = latest.provider || "Unknown";
    if (resolverGeoEl) resolverGeoEl.textContent = latest.dnsGeo || "Resolver geo unavailable";

    if (clientIpEl) clientIpEl.textContent = state.clientIp || "Detecting...";
    if (clientLocEl) {
      const extras = [state.clientLoc ? `Country: ${state.clientLoc}` : "", state.clientColo ? `Edge: ${state.clientColo}` : ""].filter(Boolean);
      clientLocEl.textContent = extras.length ? extras.join(" | ") : "Browser public egress IP";
    }

    if (ednsEl) ednsEl.textContent = latest.ednsIp ? latest.ednsIp : "Not Forwarded";
    if (ednsSubEl) ednsSubEl.textContent = latest.ednsGeo ? latest.ednsGeo : "Privacy-safe (ECS stripped)";

    // Build Leak / Hijack Verdict
    const uniqueIps = Array.from(new Set(probes.map((p) => p.dnsIp).filter(Boolean)));
    const uniqueProviders = Array.from(new Set(probes.map((p) => p.provider).filter(Boolean)));
    const hasMixedProviders = uniqueProviders.length > 1;
    const hasEdns = Boolean(latest.ednsIp);
    const hasWebRtcLeak = state.webrtc.checked && state.clientIp && state.webrtc.publicIps.some((ip) => ip !== state.clientIp);

    let verdictClass = "is-ok";
    let badgeText = "No DNS Hijack Detected";
    let msg = "";

    if (hasWebRtcLeak) {
      verdictClass = "is-warn";
      badgeText = "WebRTC IP Mismatch";
      msg = `Warning: WebRTC ICE exposed public IP (${state.webrtc.publicIps.join(", ")}) differing from your HTTP egress IP (${state.clientIp}). Disable WebRTC IP leaks in browser privacy settings.`;
    } else if (hasMixedProviders) {
      verdictClass = "is-warn";
      badgeText = "Split / Mixed DNS Resolvers";
      msg = `Multiple DNS providers responded across probes (${uniqueProviders.join(" + ")}). If you are using a VPN, your OS may be leaking secondary queries to your ISP resolver.`;
    } else if (latest.isPublic) {
      verdictClass = "is-ok";
      badgeText = "Verified Public / Encrypted DNS";
      msg = `Your device routes DNS queries through ${latest.provider} (${latest.dnsIp}). ${hasEdns ? "EDNS Client Subnet is partially forwarded." : "EDNS Client Subnet is stripped for stronger privacy."} No third-party DNS hijacking detected.`;
    } else {
      verdictClass = "is-warn";
      badgeText = "ISP / Default DNS Active";
      msg = `You are using your ISP or local network resolver (${latest.dnsGeo || latest.dnsIp}). If a VPN is turned ON right now, this indicates a DNS leak; otherwise switch to 1.1.1.1, 8.8.8.8, or Quad9 for faster encrypted lookups.`;
    }

    if (badgeEl) {
      badgeEl.className = `status-badge ${verdictClass}`;
      badgeEl.textContent = badgeText;
    }
    if (bannerEl) {
      bannerEl.className = `verdict-banner ${verdictClass}`;
      bannerEl.textContent = msg;
    }

    if (tbody) {
      tbody.innerHTML = "";
      probes.forEach((p) => {
        const tr = document.createElement("tr");
        const cells = [
          String(p.probe),
          p.dnsIp || "-",
          p.provider || "-",
          p.dnsGeo || "-",
          p.ednsIp ? `${p.ednsIp} (${p.ednsGeo || "ECS"})` : "Stripped",
          `${p.ms} ms`
        ];
        cells.forEach((txt, idx) => {
          const td = document.createElement("td");
          if (idx === 1 || idx === 4 || idx === 5) td.className = "mono-cell";
          td.textContent = txt;
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }

    if (webrtcStatusEl) {
      if (!state.webrtc.checked) {
        webrtcStatusEl.className = "status-badge";
        webrtcStatusEl.textContent = "Ready (Click 3x Check)";
      } else {
        const hasPub = state.webrtc.publicIps.length > 0;
        webrtcStatusEl.className = `status-badge ${hasWebRtcLeak ? "is-warn" : hasPub ? "is-info" : "is-ok"}`;
        webrtcStatusEl.textContent = state.webrtc.status;
      }
    }
    if (webrtcIpsEl) {
      if (!state.webrtc.checked) {
        webrtcIpsEl.textContent = "Click 'Re-Run Extended 3x Leak Check' to inspect WebRTC ICE IPv4/IPv6 candidates.";
      } else {
        const parts = [];
        if (state.webrtc.publicIps.length) parts.push(`Public: ${state.webrtc.publicIps.join(", ")}`);
        if (state.webrtc.localIps.length) parts.push(`Local: ${state.webrtc.localIps.join(", ")}`);
        if (state.webrtc.mdnsHosts.length) parts.push(`mDNS: ${state.webrtc.mdnsHosts.join(", ")}`);
        webrtcIpsEl.textContent = parts.length ? parts.join(" | ") : "No raw IP candidates exposed (mDNS obfuscated or blocked).";
      }
    }

    state.activeDns = {
      timestamp: new Date().toISOString(),
      resolverIp: latest.dnsIp,
      resolverProvider: latest.provider,
      resolverGeo: latest.dnsGeo,
      uniqueResolverIps: uniqueIps,
      clientIp: state.clientIp,
      clientCountry: state.clientLoc,
      ednsSubnet: latest.ednsIp ? { ip: latest.ednsIp, geo: latest.ednsGeo } : null,
      verdict: badgeText,
      webrtc: state.webrtc,
      probes
    };
  }

  async function runDnsAutoCheck(extended = false) {
    const badgeEl = $("leakVerdictBadge");
    const bannerEl = $("leakVerdictBanner");
    const extBtn = $("extendedLeakBtn");
    const recheckBtn = $("recheckDnsBtn");

    if (badgeEl) {
      badgeEl.className = "status-badge is-info";
      badgeEl.textContent = extended ? "Running 3x Leak + WebRTC..." : "Detecting Resolver...";
    }
    if (bannerEl) {
      bannerEl.className = "verdict-banner";
      bannerEl.textContent = extended
        ? "Running 3 non-cached recursive DNS probes and 1.8s WebRTC ICE candidate check..."
        : "Querying live recursive DNS resolver and public egress IP...";
    }
    if (extBtn) extBtn.disabled = true;
    if (recheckBtn) recheckBtn.disabled = true;

    try {
      const probeCount = extended ? 3 : 1;
      const clientPromise = detectClientIp();
      const webrtcPromise = extended ? probeWebRtcIce(1800) : Promise.resolve(state.webrtc);

      const probeResults = [];
      for (let i = 0; i < probeCount; i++) {
        try {
          const item = await runSingleEdnsProbe(i);
          probeResults.push(item);
        } catch (err) {
          probeResults.push({
            probe: i + 1,
            dnsIp: "Unavailable",
            dnsGeo: err && err.name === "AbortError" ? "Timeout" : "Probe blocked",
            provider: "Probe Failed",
            isPublic: false,
            ednsIp: "",
            ednsGeo: "",
            ms: 0
          });
        }
      }

      await clientPromise;
      state.webrtc = await webrtcPromise;
      state.probes = probeResults;
      renderDnsOverview();
    } catch (_) {
      if (badgeEl) {
        badgeEl.className = "status-badge is-err";
        badgeEl.textContent = "Detection Blocked";
      }
      if (bannerEl) {
        bannerEl.className = "verdict-banner is-err";
        bannerEl.textContent = "Unable to reach edns.ip-api.com from this browser (offline or strict privacy blocker active).";
      }
    } finally {
      if (extBtn) extBtn.disabled = false;
      if (recheckBtn) recheckBtn.disabled = false;
    }
  }

  /* =========================================================
     TAB 2: LIVE DoH SPEED BENCHMARK
  ========================================================= */
  const SPEED_PROVIDERS = [
    { id: "cloudflare", name: "Cloudflare", ip: "1.1.1.1", mode: "cors", url: () => `https://cloudflare-dns.com/dns-query?name=example.com&type=A&_=${Date.now()}_${Math.random()}`, headers: { Accept: "application/dns-json" } },
    { id: "google", name: "Google Public DNS", ip: "8.8.8.8", mode: "cors", url: () => `https://dns.google/resolve?name=example.com&type=A&_=${Date.now()}_${Math.random()}`, headers: {} },
    { id: "quad9", name: "Quad9", ip: "9.9.9.9", mode: "no-cors", url: () => `https://dns.quad9.net/dns-query?dns=${encodeDnsWireQuery("example.com", 1)}&_=${Date.now()}`, headers: {} },
    { id: "adguard", name: "AdGuard DNS", ip: "94.140.14.14", mode: "no-cors", url: () => `https://dns.adguard-dns.com/resolve?name=example.com&type=A&_=${Date.now()}_${Math.random()}`, headers: {} },
    { id: "controld", name: "Control D", ip: "76.76.2.0", mode: "cors", url: () => `https://freedns.controld.com/p0?dns=${encodeDnsWireQuery("example.com", 1)}&_=${Date.now()}`, headers: { Accept: "application/dns-message" } }
  ];

  async function runSpeedBenchmark() {
    const runBtn = $("runSpeedTestBtn");
    const winnerBadge = $("speedWinnerBadge");
    const statusText = $("speedStatusText");
    const tbody = $("speedResultsBody");
    if (!tbody) return;

    if (runBtn) runBtn.disabled = true;
    if (winnerBadge) {
      winnerBadge.className = "status-badge is-info";
      winnerBadge.textContent = "Benchmarking 5 DoH Resolvers...";
    }
    if (statusText) statusText.textContent = "Running 3 live HTTPS probes per resolver...";

    const results = [];
    for (const prov of SPEED_PROVIDERS) {
      const samples = [];
      let failed = false;
      for (let r = 0; r < 3; r++) {
        try {
          const { res, ms } = await fetchWithTimeout(prov.url(), { mode: prov.mode, headers: prov.headers }, 2200);
          if (prov.mode === "cors" && !res.ok) throw new Error(`HTTP ${res.status}`);
          samples.push(Math.max(1, ms));
        } catch (_) {
          failed = true;
        }
      }
      if (samples.length > 0) {
        const minMs = Math.min(...samples);
        const avgMs = Math.round(samples.reduce((a, b) => a + b, 0) / samples.length);
        results.push({ ...prov, ok: true, minMs, avgMs, partial: failed });
      } else {
        results.push({ ...prov, ok: false, minMs: null, avgMs: null });
      }
    }

    const okRows = results.filter((r) => r.ok);
    okRows.sort((a, b) => a.avgMs - b.avgMs);
    const winner = okRows[0] || null;
    const maxAvg = okRows.length ? Math.max(...okRows.map((r) => r.avgMs), 1) : 100;

    results.sort((a, b) => {
      if (a.ok && !b.ok) return -1;
      if (!a.ok && b.ok) return 1;
      if (!a.ok && !b.ok) return 0;
      return a.avgMs - b.avgMs;
    });

    tbody.innerHTML = "";
    results.forEach((row) => {
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      tdName.innerHTML = "";
      const strong = document.createElement("strong");
      strong.textContent = row.name;
      tdName.appendChild(strong);
      tr.appendChild(tdName);

      const tdIp = document.createElement("td");
      tdIp.className = "mono-cell";
      tdIp.textContent = row.ip;
      tr.appendChild(tdIp);

      const tdMin = document.createElement("td");
      tdMin.className = "mono-cell";
      tdMin.textContent = row.ok ? `${row.minMs} ms` : "-";
      tr.appendChild(tdMin);

      const tdAvg = document.createElement("td");
      tdAvg.className = "mono-cell";
      tdAvg.textContent = row.ok ? `${row.avgMs} ms` : "-";
      tr.appendChild(tdAvg);

      const tdBar = document.createElement("td");
      tdBar.className = "speed-bar-cell";
      const track = document.createElement("div");
      track.className = "speed-bar-track";
      const fill = document.createElement("div");
      fill.className = "speed-bar-fill";
      if (!row.ok) {
        fill.classList.add("is-blocked");
        fill.style.width = "100%";
      } else {
        if (winner && row.id === winner.id) fill.classList.add("is-winner");
        const pct = Math.max(12, Math.round((row.avgMs / maxAvg) * 100));
        fill.style.width = "0%";
        requestAnimationFrame(() => { fill.style.width = `${pct}%`; });
      }
      track.appendChild(fill);
      tdBar.appendChild(track);
      tr.appendChild(tdBar);

      const tdStat = document.createElement("td");
      const badge = document.createElement("span");
      if (!row.ok) {
        badge.className = "status-badge is-warn";
        badge.textContent = "Blocked / Timeout";
      } else if (winner && row.id === winner.id) {
        badge.className = "status-badge is-ok";
        badge.textContent = "Fastest Winner";
      } else {
        badge.className = "status-badge is-info";
        badge.textContent = "Reachable";
      }
      tdStat.appendChild(badge);
      tr.appendChild(tdStat);

      tbody.appendChild(tr);
    });

    if (winnerBadge) {
      if (winner) {
        winnerBadge.className = "status-badge is-ok";
        winnerBadge.textContent = `Winner: ${winner.name} (${winner.avgMs} ms avg)`;
      } else {
        winnerBadge.className = "status-badge is-warn";
        winnerBadge.textContent = "All DoH Endpoints Blocked / Offline";
      }
    }
    if (statusText) {
      statusText.textContent = winner
        ? `Benchmark complete (${okRows.length}/5 resolvers reachable). ${winner.name} recorded the lowest average latency.`
        : "No DoH resolver responded within 2.2s. Check network connectivity or firewall rules.";
    }
    if (runBtn) runBtn.disabled = false;
  }

  /* =========================================================
     TAB 3: LIVE DNS LOOKUP INSPECTOR
  ========================================================= */
  let activeLookupType = "ALL";

  async function resolveWithGoogleOrCf(domain, rtype) {
    try {
      return await queryDohJson("https://dns.google/resolve", domain, rtype);
    } catch (_) {
      return await queryDohJson("https://cloudflare-dns.com/dns-query", domain, rtype);
    }
  }

  async function runDnsLookup() {
    const input = $("lookupDomainInput");
    const btn = $("runLookupBtn");
    const tbody = $("lookupResultsBody");
    const statusEl = $("lookupStatusText");
    const dnssecBadge = $("lookupDnssecBadge");
    const spfBadge = $("lookupSpfBadge");
    const dmarcBadge = $("lookupDmarcBadge");
    if (!tbody) return;

    const domain = cleanDomain(input ? input.value : "example.com") || "example.com";
    if (input) input.value = domain;
    state.lookupInitialized = true;

    if (btn) btn.disabled = true;
    if (statusEl) statusEl.textContent = `Querying ${activeLookupType} records for ${domain}...`;

    const typesToQuery = activeLookupType === "ALL"
      ? ["A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA", "CAA"]
      : [activeLookupType];

    try {
      const jobs = typesToQuery.map((t) =>
        resolveWithGoogleOrCf(domain, t)
          .then((res) => ({ rtype: t, ok: true, ...res }))
          .catch(() => ({ rtype: t, ok: false, json: null, ms: 0 }))
      );

      let dmarcPromise = Promise.resolve(null);
      if (activeLookupType === "ALL" || activeLookupType === "TXT") {
        dmarcPromise = resolveWithGoogleOrCf(`_dmarc.${domain}`, "TXT").catch(() => null);
      }

      const [results, dmarcRes] = await Promise.all([Promise.all(jobs), dmarcPromise]);
      const rows = [];
      let dnssecValidated = false;
      let spfFound = false;
      let dmarcFound = false;

      results.forEach((item) => {
        if (!item.ok || !item.json) return;
        if (item.json.AD) dnssecValidated = true;
        const ans = Array.isArray(item.json.Answer) ? item.json.Answer : [];
        ans.forEach((rec) => {
          const typeName = RTYPE_NAMES[rec.type] || item.rtype;
          let priority = "-";
          let val = String(rec.data || "");
          if (typeName === "MX") {
            const m = val.match(/^(\d+)\s+(.+)$/);
            if (m) {
              priority = m[1];
              val = m[2];
            }
          }
          if (typeName === "TXT" && /v=spf1/i.test(val)) spfFound = true;
          if (typeName === "TXT" && /v=DMARC1/i.test(val)) dmarcFound = true;
          rows.push({ name: rec.name || domain, type: typeName, ttl: rec.TTL, priority, value: val });
        });
      });

      if (dmarcRes && dmarcRes.json && Array.isArray(dmarcRes.json.Answer)) {
        dmarcRes.json.Answer.forEach((rec) => {
          const val = String(rec.data || "");
          if (/v=DMARC1/i.test(val)) {
            dmarcFound = true;
            rows.push({ name: rec.name || `_dmarc.${domain}`, type: "TXT (DMARC)", ttl: rec.TTL, priority: "-", value: val });
          }
        });
      }

      tbody.innerHTML = "";
      if (!rows.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 5;
        td.textContent = `No ${activeLookupType} records returned for ${domain}.`;
        tr.appendChild(td);
        tbody.appendChild(tr);
      } else {
        rows.forEach((r) => {
          const tr = document.createElement("tr");
          [r.name, r.type, `${r.ttl}s`, r.priority, r.value].forEach((val, idx) => {
            const td = document.createElement("td");
            if (idx === 0 || idx === 2 || idx === 4) td.className = "mono-cell";
            td.textContent = String(val);
            tr.appendChild(td);
          });
          tbody.appendChild(tr);
        });
      }

      if (dnssecBadge) {
        dnssecBadge.className = `status-badge ${dnssecValidated ? "is-ok" : "is-warn"}`;
        dnssecBadge.textContent = dnssecValidated ? "DNSSEC: Validated (AD)" : "DNSSEC: Unsigned / Off";
      }
      if (spfBadge) {
        spfBadge.className = `status-badge ${spfFound ? "is-ok" : "is-warn"}`;
        spfBadge.textContent = spfFound ? "SPF: Detected" : "SPF: Not Found";
      }
      if (dmarcBadge) {
        dmarcBadge.className = `status-badge ${dmarcFound ? "is-ok" : "is-warn"}`;
        dmarcBadge.textContent = dmarcFound ? "DMARC: Detected" : "DMARC: Not Found";
      }
      if (statusEl) {
        statusEl.textContent = `Found ${rows.length} record(s) for ${domain} (${activeLookupType}).`;
      }

      state.lastLookupJson = { domain, queryType: activeLookupType, dnssecValidated, spfFound, dmarcFound, records: rows };
    } catch (_) {
      if (statusEl) statusEl.textContent = `DNS lookup failed for ${domain}. Check domain name or connectivity.`;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  /* =========================================================
     TAB 4: CONCURRENT MULTI-RESOLVER PROPAGATION CHECKER
  ========================================================= */
  const PROP_RESOLVERS = [
    { name: "Google Public DNS", meta: "8.8.8.8 (Global)", kind: "json", url: "https://dns.google/resolve" },
    { name: "Cloudflare", meta: "1.1.1.1 (Anycast)", kind: "json", url: "https://cloudflare-dns.com/dns-query" },
    { name: "Control D", meta: "76.76.2.0 (Anycast)", kind: "wire", url: "https://freedns.controld.com/p0" },
    { name: "CleanBrowsing", meta: "185.228.168.9 (Anycast)", kind: "wire", url: "https://doh.cleanbrowsing.org/doh/security-filter/" },
    { name: "DNS.SB", meta: "185.222.222.222 (Europe/Global)", kind: "json", url: "https://dns.sb/dns-query" },
    { name: "AliDNS", meta: "223.5.5.5 (Asia-Pacific)", kind: "json", url: "https://dns.alidns.com/resolve" }
  ];

  async function runPropagationCheck() {
    const input = $("propDomainInput");
    const typeSel = $("propTypeSelect");
    const btn = $("runPropBtn");
    const tbody = $("propResultsBody");
    const badge = $("propConsensusBadge");
    const bar = $("propConsensusBar");
    const statusEl = $("propStatusText");
    if (!tbody) return;

    const domain = cleanDomain(input ? input.value : "example.com") || "example.com";
    const rtype = typeSel ? typeSel.value : "A";
    if (input) input.value = domain;
    state.propInitialized = true;

    if (btn) btn.disabled = true;
    if (statusEl) statusEl.textContent = `Checking ${rtype} propagation for ${domain} across ${PROP_RESOLVERS.length} DoH resolvers...`;

    const checks = await Promise.all(PROP_RESOLVERS.map(async (r) => {
      try {
        const res = r.kind === "wire"
          ? await queryDohWire(r.url, domain, rtype)
          : await queryDohJson(r.url, domain, rtype);
        const ans = Array.isArray(res.json.Answer) ? res.json.Answer : [];
        const rtypeCode = RTYPE_MAP[rtype];
        const filtered = ans.filter((a) => !rtypeCode || a.type === rtypeCode || a.type === 5);
        const vals = filtered.map((a) => String(a.data || "").replace(/\.$/, "").toLowerCase()).sort();
        const minTtl = filtered.length ? Math.min(...filtered.map((a) => Number(a.TTL) || 0)) : null;
        return { ...r, ok: true, ms: res.ms, answers: filtered.map((a) => String(a.data || "")), sig: vals.join("|") || "NO_RECORD", ttl: minTtl };
      } catch (_) {
        return { ...r, ok: false, ms: 0, answers: [], sig: "ERROR", ttl: null };
      }
    }));

    const okChecks = checks.filter((c) => c.ok);
    const freq = {};
    okChecks.forEach((c) => { freq[c.sig] = (freq[c.sig] || 0) + 1; });
    let topSig = "";
    let topCount = 0;
    Object.entries(freq).forEach(([sig, cnt]) => {
      if (cnt > topCount) {
        topSig = sig;
        topCount = cnt;
      }
    });

    const pct = okChecks.length ? Math.round((topCount / okChecks.length) * 100) : 0;

    tbody.innerHTML = "";
    checks.forEach((c) => {
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      tdName.textContent = c.name;
      tr.appendChild(tdName);

      const tdMeta = document.createElement("td");
      tdMeta.className = "mono-cell";
      tdMeta.textContent = c.meta;
      tr.appendChild(tdMeta);

      const tdStat = document.createElement("td");
      const stBadge = document.createElement("span");
      if (!c.ok) {
        stBadge.className = "status-badge is-warn";
        stBadge.textContent = "Timeout / Blocked";
      } else if (c.sig === topSig && topSig !== "NO_RECORD") {
        stBadge.className = "status-badge is-ok";
        stBadge.textContent = "Propagated";
      } else if (c.sig === "NO_RECORD") {
        stBadge.className = "status-badge is-warn";
        stBadge.textContent = "Empty";
      } else {
        stBadge.className = "status-badge is-info";
        stBadge.textContent = "Differs";
      }
      tdStat.appendChild(stBadge);
      tr.appendChild(tdStat);

      const tdAns = document.createElement("td");
      tdAns.className = "mono-cell";
      tdAns.textContent = c.ok ? (c.answers.length ? c.answers.join(", ") : "No matching record") : "-";
      tr.appendChild(tdAns);

      const tdTtl = document.createElement("td");
      tdTtl.className = "mono-cell";
      tdTtl.textContent = c.ttl !== null ? `${c.ttl}s` : "-";
      tr.appendChild(tdTtl);

      const tdMs = document.createElement("td");
      tdMs.className = "mono-cell";
      tdMs.textContent = c.ok ? `${c.ms} ms` : "-";
      tr.appendChild(tdMs);

      tbody.appendChild(tr);
    });

    if (badge) {
      badge.className = `status-badge ${pct >= 80 ? "is-ok" : pct >= 50 ? "is-info" : "is-warn"}`;
      badge.textContent = `${pct}% Consensus (${topCount}/${okChecks.length} match)`;
    }
    if (bar) {
      bar.style.width = `${pct}%`;
    }
    if (statusEl) {
      statusEl.textContent = `Checked ${domain} (${rtype}) across ${okChecks.length}/${checks.length} reachable resolvers.`;
    }
    if (btn) btn.disabled = false;
  }

  /* =========================================================
     TAB 5: REVERSE DNS (PTR) + FCrDNS VERIFICATION
  ========================================================= */
  function ipToArpa(ipRaw) {
    const ip = String(ipRaw || "").trim();
    const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) {
      const octs = [v4[1], v4[2], v4[3], v4[4]].map(Number);
      if (octs.some((o) => o < 0 || o > 255)) return null;
      return { version: 4, ip, arpa: `${octs.reverse().join(".")}.in-addr.arpa` };
    }

    if (ip.includes(":") && /^[0-9a-f:]+$/i.test(ip)) {
      const halves = ip.split("::");
      if (halves.length > 2) return null;
      const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
      const right = halves[1] ? halves[1].split(":").filter(Boolean) : [];
      const missing = 8 - (left.length + right.length);
      if (missing < 0) return null;
      const full = [...left, ...Array(missing).fill("0"), ...right];
      if (full.length !== 8) return null;
      const hex = full.map((g) => g.padStart(4, "0")).join("").toLowerCase();
      if (hex.length !== 32) return null;
      return { version: 6, ip, arpa: `${hex.split("").reverse().join(".")}.ip6.arpa` };
    }
    return null;
  }

  async function runReverseLookup() {
    const input = $("reverseIpInput");
    const btn = $("runReverseBtn");
    const arpaEl = $("reverseArpaVal");
    const fcrBadge = $("fcrdnsBadge");
    const statusEl = $("reverseStatusText");
    const tbody = $("reverseResultsBody");
    if (!tbody) return;

    const rawIp = String(input ? input.value : "8.8.8.8").trim() || "8.8.8.8";
    const parsed = ipToArpa(rawIp);
    state.reverseInitialized = true;

    if (!parsed) {
      if (arpaEl) arpaEl.textContent = "Invalid IPv4 or IPv6 address";
      if (fcrBadge) {
        fcrBadge.className = "status-badge is-err";
        fcrBadge.textContent = "Invalid IP";
      }
      if (statusEl) statusEl.textContent = "Enter a valid IPv4 (e.g. 8.8.8.8) or IPv6 (e.g. 2001:4860:4860::8888) address.";
      return;
    }

    if (input) input.value = parsed.ip;
    if (arpaEl) arpaEl.textContent = parsed.arpa;
    if (btn) btn.disabled = true;
    if (statusEl) statusEl.textContent = `Querying PTR record for ${parsed.arpa}...`;

    try {
      const ptrRes = await resolveWithGoogleOrCf(parsed.arpa, "PTR");
      const ptrAnswers = Array.isArray(ptrRes.json.Answer) ? ptrRes.json.Answer.filter((a) => a.type === 12) : [];

      tbody.innerHTML = "";
      if (!ptrAnswers.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 4;
        td.textContent = `No PTR record found for ${parsed.ip} (${parsed.arpa}).`;
        tr.appendChild(td);
        tbody.appendChild(tr);

        if (fcrBadge) {
          fcrBadge.className = "status-badge is-warn";
          fcrBadge.textContent = "No PTR Record";
        }
        if (statusEl) statusEl.textContent = "Reverse DNS lookup complete: no PTR hostname configured for this IP.";
        return;
      }

      const firstHost = String(ptrAnswers[0].data || "").replace(/\.$/, "");
      let fcrVerified = false;
      let forwardIps = [];

      if (firstHost) {
        try {
          const fwdType = parsed.version === 6 ? "AAAA" : "A";
          const fwdRes = await resolveWithGoogleOrCf(firstHost, fwdType);
          const fwdAns = Array.isArray(fwdRes.json.Answer) ? fwdRes.json.Answer : [];
          forwardIps = fwdAns.map((a) => String(a.data || "").toLowerCase());
          fcrVerified = forwardIps.includes(parsed.ip.toLowerCase());
        } catch (_) {}
      }

      ptrAnswers.forEach((rec) => {
        const host = String(rec.data || "").replace(/\.$/, "");
        const tr = document.createElement("tr");
        [
          parsed.ip,
          host,
          `${rec.TTL}s`,
          fcrVerified ? `Confirmed (${forwardIps.join(", ")})` : (forwardIps.length ? `Mismatch (${forwardIps.join(", ")})` : "Unconfirmed")
        ].forEach((val, idx) => {
          const td = document.createElement("td");
          if (idx !== 2) td.className = "mono-cell";
          td.textContent = val;
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });

      if (fcrBadge) {
        fcrBadge.className = `status-badge ${fcrVerified ? "is-ok" : "is-warn"}`;
        fcrBadge.textContent = fcrVerified ? "FCrDNS: Verified" : "FCrDNS: Unconfirmed";
      }
      if (statusEl) {
        statusEl.textContent = fcrVerified
          ? `Verified: ${parsed.ip} resolves to ${firstHost}, and forward ${parsed.version === 6 ? "AAAA" : "A"} confirms ${parsed.ip}.`
          : `PTR resolved to ${firstHost}, but forward DNS did not confirm ${parsed.ip}.`;
      }
    } catch (_) {
      if (statusEl) statusEl.textContent = `Reverse PTR lookup failed for ${parsed.ip}.`;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  /* =========================================================
     WIRE EVENT LISTENERS & AUTO-START
  ========================================================= */
  const recheckBtn = $("recheckDnsBtn");
  const extendedBtn = $("extendedLeakBtn");
  const copyDiagBtn = $("copyDiagJsonBtn");

  if (recheckBtn) recheckBtn.addEventListener("click", () => runDnsAutoCheck(false));
  if (extendedBtn) extendedBtn.addEventListener("click", () => runDnsAutoCheck(true));
  if (copyDiagBtn) {
    copyDiagBtn.addEventListener("click", () => {
      const payload = state.activeDns || { status: "Pending" };
      copyText(copyDiagBtn, JSON.stringify(payload, null, 2));
    });
  }

  const runSpeedBtn = $("runSpeedTestBtn");
  if (runSpeedBtn) runSpeedBtn.addEventListener("click", runSpeedBenchmark);

  const lookupBtn = $("runLookupBtn");
  const lookupInput = $("lookupDomainInput");
  const copyLookupBtn = $("copyLookupJsonBtn");
  const sampleChips = Array.from(consoleEl.querySelectorAll("button.sample-chip[data-domain]"));
  const recordPills = Array.from(consoleEl.querySelectorAll("button.record-pill[data-rtype]"));

  if (lookupBtn) lookupBtn.addEventListener("click", runDnsLookup);
  if (lookupInput) {
    lookupInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runDnsLookup();
      }
    });
  }
  if (copyLookupBtn) {
    copyLookupBtn.addEventListener("click", () => {
      copyText(copyLookupBtn, JSON.stringify(state.lastLookupJson || { status: "Run a lookup first" }, null, 2));
    });
  }
  sampleChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      if (lookupInput) lookupInput.value = chip.dataset.domain || "example.com";
      runDnsLookup();
    });
  });
  recordPills.forEach((pill) => {
    pill.addEventListener("click", () => {
      activeLookupType = pill.dataset.rtype || "ALL";
      recordPills.forEach((p) => {
        const on = p === pill;
        p.classList.toggle("active", on);
        p.setAttribute("aria-pressed", String(on));
      });
      runDnsLookup();
    });
  });

  const propBtn = $("runPropBtn");
  const propInput = $("propDomainInput");
  if (propBtn) propBtn.addEventListener("click", runPropagationCheck);
  if (propInput) {
    propInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runPropagationCheck();
      }
    });
  }

  const revBtn = $("runReverseBtn");
  const revInput = $("reverseIpInput");
  const useMyIpBtn = $("useMyIpBtn");
  if (revBtn) revBtn.addEventListener("click", runReverseLookup);
  if (revInput) {
    revInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        runReverseLookup();
      }
    });
  }
  if (useMyIpBtn) {
    useMyIpBtn.addEventListener("click", async () => {
      useMyIpBtn.disabled = true;
      if (!state.clientIp) await detectClientIp();
      if (revInput && state.clientIp) revInput.value = state.clientIp;
      useMyIpBtn.disabled = false;
      runReverseLookup();
    });
  }

  window.DnsEngine = {
    runDnsAutoCheck,
    runSpeedBenchmark,
    runDnsLookup,
    runPropagationCheck,
    runReverseLookup,
    onModeActivated(mode) {
      if (mode === "lookup" && !state.lookupInitialized) runDnsLookup();
      if (mode === "propagation" && !state.propInitialized) runPropagationCheck();
      if (mode === "reverse" && !state.reverseInitialized) runReverseLookup();
    }
  };

  // Auto-query live resolver immediately on page load (zero user click or getUserMedia)
  const autoExt = document.body && document.body.dataset && document.body.dataset.autoExtended === "true";
  runDnsAutoCheck(Boolean(autoExt));

  const initialMode = window.DnsModes && typeof window.DnsModes.getActiveMode === "function"
    ? window.DnsModes.getActiveMode()
    : (document.body && document.body.dataset ? document.body.dataset.defaultMode : "mydns");
  if (initialMode && initialMode !== "mydns") {
    window.DnsEngine.onModeActivated(initialMode);
  }
})();
