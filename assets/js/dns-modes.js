(() => {
  "use strict";

  const consoleEl = document.getElementById("dnsConsole");
  if (!consoleEl) return;

  const cfg = window.DNS_CONFIG || {};
  const tabs = Array.from(consoleEl.querySelectorAll("button.mode-tab[data-mode]"));
  const modePanels = Array.from(consoleEl.querySelectorAll("[data-panel], [data-modes]"));
  const osSelect = document.getElementById("osSelect");
  const presetSelect = document.getElementById("dnsPresetSelect");
  const osOutput = document.getElementById("osGuideOutput");

  const VALID_MODES = ["mydns", "speed", "lookup", "propagation", "reverse", "osguide"];

  function resolveInitialMode() {
    const bodyMode = document.body && document.body.dataset ? document.body.dataset.defaultMode : "";
    const candidate = bodyMode || cfg.defaultMode || consoleEl.dataset.defaultMode || "mydns";
    return VALID_MODES.includes(candidate) ? candidate : "mydns";
  }

  let activeMode = resolveInitialMode();

  const PRESETS = {
    cloudflare: {
      name: "Cloudflare DNS (1.1.1.1)",
      v4Primary: "1.1.1.1",
      v4Secondary: "1.0.0.1",
      v6Primary: "2606:4700:4700::1111",
      v6Secondary: "2606:4700:4700::1001",
      dotHost: "one.one.one.one",
      dohUrl: "https://cloudflare-dns.com/dns-query",
      note: "Fastest global anycast DNS with no-logs privacy commitment."
    },
    google: {
      name: "Google Public DNS (8.8.8.8)",
      v4Primary: "8.8.8.8",
      v4Secondary: "8.8.4.4",
      v6Primary: "2001:4860:4860::8888",
      v6Secondary: "2001:4860:4860::8844",
      dotHost: "dns.google",
      dohUrl: "https://dns.google/dns-query",
      note: "High-reliability global DNSSEC-validating anycast resolver."
    },
    quad9: {
      name: "Quad9 Security DNS (9.9.9.9)",
      v4Primary: "9.9.9.9",
      v4Secondary: "149.112.112.112",
      v6Primary: "2620:fe::fe",
      v6Secondary: "2620:fe::9",
      dotHost: "dns.quad9.net",
      dohUrl: "https://dns.quad9.net/dns-query",
      note: "Malware and phishing threat-blocking recursive DNS (Swiss privacy jurisdiction)."
    },
    adguard: {
      name: "AdGuard DNS (94.140.14.14)",
      v4Primary: "94.140.14.14",
      v4Secondary: "94.140.15.15",
      v6Primary: "2a10:50c0::ad1:ff",
      v6Secondary: "2a10:50c0::ad2:ff",
      dotHost: "dns.adguard-dns.com",
      dohUrl: "https://dns.adguard-dns.com/dns-query",
      note: "Blocks ad, tracker, and telemetry domains at the DNS layer."
    }
  };

  const OS_GUIDES = {
    windows11: {
      label: "Windows 11 / 10 (CMD & PowerShell)",
      checkCmd: () => "ipconfig /all | findstr /i \"DNS Servers\"\nnslookup example.com",
      flushCmd: () => "ipconfig /flushdns",
      applyCmd: (p) => `netsh interface ip set dns name="Wi-Fi" static ${p.v4Primary}\nnetsh interface ip add dns name="Wi-Fi" ${p.v4Secondary} index=2`,
      steps: (p) => [
        "Open Settings > Network & internet > Wi-Fi (or Ethernet) > Hardware properties.",
        `Click Edit next to DNS server assignment, choose Manual, and enable IPv4 (and DoH: On, automatic template).`,
        `Enter Preferred DNS ${p.v4Primary} and Alternate DNS ${p.v4Secondary}.`,
        "Run ipconfig /flushdns in Command Prompt to clear stale ISP cache."
      ]
    },
    macos: {
      label: "macOS (MacBook / iMac Terminal)",
      checkCmd: () => "scutil --dns | grep 'nameserver\\[0\\]'\ndig +short whoami.akamai.net",
      flushCmd: () => "sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder",
      applyCmd: (p) => `networksetup -setdnsservers "Wi-Fi" ${p.v4Primary} ${p.v4Secondary}`,
      steps: (p) => [
        "Open System Settings > Network > Wi-Fi (or Ethernet) > Details > DNS.",
        `Click + under DNS Servers and add ${p.v4Primary} and ${p.v4Secondary}.`,
        "Click OK and flush the macOS mDNSResponder cache in Terminal."
      ]
    },
    linux: {
      label: "Linux (systemd-resolved / NetworkManager)",
      checkCmd: () => "resolvectl status\ncat /etc/resolv.conf",
      flushCmd: () => "sudo resolvectl flush-caches",
      applyCmd: (p) => `sudo resolvectl dns eth0 ${p.v4Primary} ${p.v4Secondary}\nsudo resolvectl dnsovertls eth0 yes`,
      steps: (p) => [
        "Verify your active interface name with resolvectl status (e.g., eth0, wlan0, or enp0s3).",
        `Apply ${p.v4Primary} and ${p.v4Secondary} via NetworkManager (nmcli) or /etc/systemd/resolved.conf.`,
        `For DNS-over-TLS, set DNS=${p.v4Primary}#${p.dotHost} and DNSOverTLS=yes, then restart systemd-resolved.`
      ]
    },
    android: {
      label: "Android Private DNS (DoT)",
      checkCmd: () => "# In Android Settings or Termux:\ngetprop net.dns1",
      flushCmd: () => "# Toggle Airplane Mode ON for 5 seconds, then OFF\n# Or in Chrome: chrome://net-internals/#dns -> Clear host cache",
      applyCmd: (p) => `Private DNS hostname:\n${p.dotHost}`,
      steps: (p) => [
        "Open Settings > Network & internet > Private DNS (on Samsung: Connections > More connection settings > Private DNS).",
        "Select Private DNS provider hostname.",
        `Enter ${p.dotHost} and tap Save.`,
        "Reload this page to confirm your active resolver now matches the encrypted provider."
      ]
    },
    iphone: {
      label: "iPhone / iPad (iOS Wi-Fi DNS)",
      checkCmd: () => "# Open Settings > Wi-Fi > (i) > Configure DNS\n# Or reload WhatIsMyDNS in Safari",
      flushCmd: () => "# Toggle Airplane Mode ON for 5 seconds, then OFF to flush iOS DNS cache",
      applyCmd: (p) => `Primary IPv4: ${p.v4Primary}\nSecondary IPv4: ${p.v4Secondary}\nPrimary IPv6: ${p.v6Primary}`,
      steps: (p) => [
        "Open iPhone Settings > Wi-Fi and tap the blue (i) icon next to your connected network.",
        "Scroll to DNS > Configure DNS and switch from Automatic to Manual.",
        `Remove old ISP entries, tap Add Server, and enter ${p.v4Primary} and ${p.v4Secondary}.`,
        "Tap Save in the top corner and re-check on WhatIsMyDNS."
      ]
    },
    chrome: {
      label: "Chrome / Edge Secure DNS (DoH)",
      checkCmd: () => "chrome://net-internals/#dns",
      flushCmd: () => "Open chrome://net-internals/#dns and click 'Clear host cache'",
      applyCmd: (p) => `Custom Secure DNS (DoH) URL:\n${p.dohUrl}`,
      steps: (p) => [
        "Open Chrome Settings > Privacy and security > Security.",
        "Scroll to Advanced and toggle ON 'Use secure DNS'.",
        `Choose 'With Custom' and paste ${p.dohUrl} (or pick the built-in provider).`,
        "Browser queries now bypass OS/ISP DNS using encrypted HTTPS port 443."
      ]
    },
    router: {
      label: "Home Wi-Fi Router (Whole Network)",
      checkCmd: () => "# Router Admin WAN / LAN DHCP DNS Status\n# Common gateways: 192.168.1.1 or 192.168.0.1",
      flushCmd: () => "# Save WAN/DHCP settings, reboot router, and renew client Wi-Fi lease",
      applyCmd: (p) => `Primary DNS: ${p.v4Primary}\nSecondary DNS: ${p.v4Secondary}\nIPv6 Primary: ${p.v6Primary}`,
      steps: (p) => [
        "Sign in to your router admin page (typically http://192.168.1.1 or http://192.168.0.1).",
        "Locate Internet / WAN DNS or LAN DHCP Server DNS settings.",
        `Set Primary DNS to ${p.v4Primary} and Secondary DNS to ${p.v4Secondary}.`,
        "Save and reboot the router so phones, TVs, and laptops inherit the new DNS automatically."
      ]
    }
  };

  function detectDefaultOs() {
    if (cfg.defaultOs && OS_GUIDES[cfg.defaultOs]) return cfg.defaultOs;
    const ua = navigator.userAgent || "";
    if (/Android/i.test(ua)) return "android";
    if (/iPhone|iPad|iPod/i.test(ua)) return "iphone";
    if (/Linux/i.test(ua) && !/Android/i.test(ua)) return "linux";
    if (/Macintosh|Mac OS X/i.test(ua)) return "macos";
    return "windows11";
  }

  function copyWithFeedback(btn, text) {
    const done = () => {
      const orig = btn.textContent;
      btn.textContent = "Copied!";
      btn.disabled = true;
      setTimeout(() => {
        btn.textContent = orig;
        btn.disabled = false;
      }, 1600);
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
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

  function buildCmdCard(title, cmdText, copyLabel) {
    const card = document.createElement("div");
    card.className = "cmd-card";

    const head = document.createElement("div");
    head.className = "cmd-card-head";

    const strong = document.createElement("strong");
    strong.textContent = title;
    head.appendChild(strong);

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-secondary copy-mini-btn";
    copyBtn.textContent = copyLabel || "Copy Command";
    copyBtn.addEventListener("click", () => copyWithFeedback(copyBtn, cmdText));
    head.appendChild(copyBtn);

    const pre = document.createElement("pre");
    pre.className = "cmd-pre";
    pre.textContent = cmdText;

    card.appendChild(head);
    card.appendChild(pre);
    return card;
  }

  function renderOsGuide() {
    if (!osOutput) return;
    const osKey = osSelect && OS_GUIDES[osSelect.value] ? osSelect.value : detectDefaultOs();
    const presetKey = presetSelect && PRESETS[presetSelect.value] ? presetSelect.value : "cloudflare";
    const guide = OS_GUIDES[osKey];
    const preset = PRESETS[presetKey];

    osOutput.innerHTML = "";

    const summary = document.createElement("div");
    summary.className = "verdict-banner is-ok";
    summary.style.marginBottom = "0";
    summary.textContent = `${guide.label} with ${preset.name}: IPv4 ${preset.v4Primary} / ${preset.v4Secondary} | DoT ${preset.dotHost}. ${preset.note}`;
    osOutput.appendChild(summary);

    osOutput.appendChild(buildCmdCard("1. Check Active DNS Command", guide.checkCmd(preset), "Copy Check"));
    osOutput.appendChild(buildCmdCard("2. Apply / Change DNS Configuration", guide.applyCmd(preset), "Copy Setup"));
    osOutput.appendChild(buildCmdCard("3. Flush DNS Cache Command", guide.flushCmd(preset), "Copy Flush"));

    const stepsCard = document.createElement("div");
    stepsCard.className = "cmd-card";
    const stepsTitle = document.createElement("strong");
    stepsTitle.style.display = "block";
    stepsTitle.style.marginBottom = "8px";
    stepsTitle.textContent = `Step-by-Step Setup (${guide.label})`;
    stepsCard.appendChild(stepsTitle);

    const ol = document.createElement("ol");
    ol.className = "os-steps-list";
    guide.steps(preset).forEach((step) => {
      const li = document.createElement("li");
      li.textContent = step;
      ol.appendChild(li);
    });
    stepsCard.appendChild(ol);
    osOutput.appendChild(stepsCard);
  }

  function activateMode(mode) {
    activeMode = VALID_MODES.includes(mode) ? mode : "mydns";

    tabs.forEach((btn) => {
      const isMatch = btn.dataset.mode === activeMode;
      btn.classList.toggle("active", isMatch);
      btn.setAttribute("aria-selected", String(isMatch));
    });

    modePanels.forEach((panel) => {
      const single = panel.dataset.panel;
      const multi = panel.dataset.modes ? panel.dataset.modes.split(/\s+/).filter(Boolean) : [];
      const visible = single ? single === activeMode : multi.includes(activeMode);
      panel.toggleAttribute("hidden", !visible);
    });

    if (window.DnsEngine && typeof window.DnsEngine.onModeActivated === "function") {
      window.DnsEngine.onModeActivated(activeMode);
    }
  }

  tabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      activateMode(btn.dataset.mode || "mydns");
    });
  });

  if (osSelect) {
    if (!osSelect.value || !OS_GUIDES[osSelect.value]) {
      osSelect.value = detectDefaultOs();
    }
    osSelect.addEventListener("change", renderOsGuide);
  }

  if (presetSelect) {
    if (!presetSelect.value || !PRESETS[presetSelect.value]) {
      presetSelect.value = "cloudflare";
    }
    presetSelect.addEventListener("change", renderOsGuide);
  }

  renderOsGuide();
  activateMode(activeMode);

  window.DnsModes = {
    activateMode,
    renderOsGuide,
    getActiveMode: () => activeMode
  };
})();
