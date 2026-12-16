(() => {
  "use strict";

  const THEME_KEY = "dns_theme_v1";
  const html = document.documentElement;
  const themeBtn = document.getElementById("themeToggleBtn");
  const sunIcon = document.getElementById("themeSunIcon");
  const moonIcon = document.getElementById("themeMoonIcon");
  const langSelect = document.getElementById("langSelect");
  const menuToggleBtn = document.getElementById("menuToggleBtn") || document.getElementById("navToggleBtn");
  const mobileDrawer = document.getElementById("mobileDrawer");
  const yearSpan = document.getElementById("yearSpan");
  const contactForm = document.getElementById("contactFeedbackForm");
  const formResult = document.getElementById("formResult");

  if (yearSpan) {
    yearSpan.textContent = String(new Date().getFullYear());
  }

  function safeGetTheme() {
    try {
      return localStorage.getItem(THEME_KEY) || "day";
    } catch (_) {
      return "day";
    }
  }

  function safeSetTheme(theme) {
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch (_) {}
  }

  function applyTheme(theme) {
    const normalized = theme === "night" ? "night" : "day";
    html.dataset.theme = normalized;
    safeSetTheme(normalized);
    if (sunIcon && moonIcon) {
      sunIcon.toggleAttribute("hidden", normalized === "day");
      moonIcon.toggleAttribute("hidden", normalized !== "day");
    }
    if (themeBtn) {
      themeBtn.setAttribute("aria-pressed", String(normalized === "night"));
    }
  }

  // Light-first default ("day"), Dark option second ("night")
  applyTheme(safeGetTheme());

  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      applyTheme(html.dataset.theme === "day" ? "night" : "day");
    });
  }

  if (langSelect) {
    langSelect.addEventListener("change", () => {
      const code = langSelect.value;
      window.location.href = code === "en" ? "/" : `/${code}/`;
    });
  }

  if (menuToggleBtn && mobileDrawer) {
    menuToggleBtn.addEventListener("click", () => {
      const willOpen = mobileDrawer.hidden;
      mobileDrawer.hidden = !willOpen;
      menuToggleBtn.setAttribute("aria-expanded", String(willOpen));
    });
    mobileDrawer.addEventListener("click", (ev) => {
      if (ev.target && ev.target.tagName === "A") {
        mobileDrawer.hidden = true;
        menuToggleBtn.setAttribute("aria-expanded", "false");
      }
    });
  }

  if (contactForm && formResult) {
    contactForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const nameInput = document.getElementById("fbName");
      const topicInput = document.getElementById("fbTopic");
      const msgInput = document.getElementById("fbMsg");
      const name = String(nameInput ? nameInput.value : "").trim();
      const topic = String(topicInput ? topicInput.value : "Feedback").trim() || "Feedback";
      const message = String(msgInput ? msgInput.value : "").trim();

      if (!name || message.length < 5) {
        formResult.textContent = "Please enter your name and a brief message (at least 5 characters).";
        formResult.hidden = false;
        return;
      }

      const subject = encodeURIComponent(`[WhatIsMyDNS ${topic}] from ${name}`);
      const body = encodeURIComponent(`${message}\n\nSubmitted from: ${window.location.href}`);
      formResult.textContent = `Thank you, ${name}. Your message is ready: `;
      const link = document.createElement("a");
      link.href = `mailto:kpimple234+dns@gmail.com?subject=${subject}&body=${body}`;
      link.textContent = "Send via your email app";
      formResult.appendChild(link);
      formResult.appendChild(document.createTextNode("."));
      formResult.hidden = false;
      contactForm.reset();
    });
  }

  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    });
  }
})();
