/* ==========================================================================
   VaultChain v2 — Interactive Cybersecurity Animations & Client Utilities
   ========================================================================== */

(function () {
  "use strict";

  // 1. Register PWA Service Worker for Mobile Installability
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    });
  }

  // 2. Ultra-Lightweight Light-Sky Encrypted Mesh Canvas (throttled & auto-paused)
  function initCyberMesh() {
    const canvas = document.getElementById("cyber-canvas");
    if (!canvas) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

    const ctx = canvas.getContext("2d", { alpha: true });
    if (!ctx) return;
    let width = 0;
    let height = 0;
    let nodes = [];
    let packets = [];
    let rafId = null;
    let lastFrame = 0;
    const FRAME_INTERVAL = 42; // ~24 fps keeps background smooth with minimal CPU/GPU load
    const pointer = { x: -999, y: -999 };

    function resize() {
      // Use CSS-pixel resolution (dpr=1) for soft background mesh: 4x fewer pixels on HiDPI
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = width;
      canvas.height = height;

      const count = width < 768 ? 14 : 24;
      nodes = Array.from({ length: count }, () => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.4,
        vy: (Math.random() - 0.5) * 0.4,
        r: Math.random() * 1.8 + 1.3,
      }));
      packets = [];
    }

    let resizeTimer = null;
    window.addEventListener("resize", () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(resize, 150);
    }, { passive: true });
    window.addEventListener("pointermove", (e) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
    }, { passive: true });
    resize();

    function tick(now) {
      if (document.hidden) {
        rafId = null;
        return;
      }
      rafId = requestAnimationFrame(tick);
      if (now - lastFrame < FRAME_INTERVAL) return;
      lastFrame = now;

      ctx.clearRect(0, 0, width, height);
      const maxDist = width < 768 ? 115 : 150;
      const maxDistSq = maxDist * maxDist;

      // Batch mesh edges in a single lightweight stroke
      ctx.strokeStyle = "rgba(114, 208, 251, 0.22)";
      ctx.lineWidth = 1;
      ctx.beginPath();

      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        a.x += a.vx;
        a.y += a.vy;
        if (a.x < 0 || a.x > width) a.vx *= -1;
        if (a.y < 0 || a.y > height) a.vy *= -1;

        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          if (dx * dx + dy * dy < maxDistSq) {
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            if (packets.length < 8 && Math.random() < 0.002) {
              packets.push({ a, b, t: 0, speed: 0.018 + Math.random() * 0.012 });
            }
          }
        }
      }
      ctx.stroke();

      // Pointer subtle links in a single path
      if (pointer.x > 0 && pointer.y > 0) {
        ctx.strokeStyle = "rgba(70, 190, 246, 0.22)";
        ctx.beginPath();
        for (let i = 0; i < nodes.length; i++) {
          const a = nodes[i];
          const pdx = a.x - pointer.x;
          const pdy = a.y - pointer.y;
          if (pdx * pdx + pdy * pdy < 16900) {
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(pointer.x, pointer.y);
          }
        }
        ctx.stroke();
      }

      // Batch all nodes in one fill path
      ctx.fillStyle = "rgba(114, 208, 251, 0.36)";
      ctx.beginPath();
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        ctx.moveTo(a.x + a.r, a.y);
        ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
      }
      ctx.fill();

      // Batch encrypted data packets in one fill path
      if (packets.length) {
        ctx.fillStyle = "rgba(70, 190, 246, 0.65)";
        ctx.beginPath();
        for (let k = packets.length - 1; k >= 0; k--) {
          const p = packets[k];
          p.t += p.speed;
          if (p.t >= 1) {
            packets.splice(k, 1);
            continue;
          }
          const px = p.a.x + (p.b.x - p.a.x) * p.t;
          const py = p.a.y + (p.b.y - p.a.y) * p.t;
          ctx.moveTo(px + 2.3, py);
          ctx.arc(px, py, 2.3, 0, Math.PI * 2);
        }
        ctx.fill();
      }
    }

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && !rafId) {
        lastFrame = 0;
        rafId = requestAnimationFrame(tick);
      }
    });
    rafId = requestAnimationFrame(tick);
  }

  // 3. Toast Helper & Copy-to-Clipboard
  window.showVaultToast = function (msg) {
    const el = document.getElementById("vc-toast");
    if (!el) return;
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.remove("show"), 2600);
  };

  window.copyText = function (text, label) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        window.showVaultToast(`${label || "Copied"} to clipboard`);
      });
    } else {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      window.showVaultToast(`${label || "Copied"} to clipboard`);
    }
  };

  // 4. Password Visibility Toggle
  window.togglePassword = function (id, btn) {
    const el = document.getElementById(id);
    if (!el) return;
    if (el.type === "password") {
      el.type = "text";
      btn.textContent = "Hide";
    } else {
      el.type = "password";
      btn.textContent = "Show";
    }
  };

  // 5. Real-time Password Strength Meter
  function initPasswordMeters() {
    document.querySelectorAll("[data-strength-for]").forEach((barWrap) => {
      const input = document.getElementById(barWrap.dataset.strengthFor);
      if (!input) return;
      const fill = barWrap.querySelector(".strength-fill");
      const label = barWrap.querySelector(".strength-label");
      input.addEventListener("input", () => {
        const val = input.value || "";
        let score = 0;
        if (val.length >= 6) score += 25;
        if (val.length >= 10) score += 20;
        if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score += 20;
        if (/\d/.test(val)) score += 15;
        if (/[^A-Za-z0-9]/.test(val)) score += 20;

        fill.style.width = `${score}%`;
        if (!val) {
          fill.style.background = "transparent";
          label.textContent = "";
        } else if (score < 45) {
          fill.style.background = "#e11d48";
          label.textContent = "Weak — add length, uppercase & symbols";
        } else if (score < 75) {
          fill.style.background = "#d97706";
          label.textContent = "Moderate — add numbers or special characters";
        } else {
          fill.style.background = "#059669";
          label.textContent = "Strong — Zero-Trust grade passphrase";
        }
      });
    });
  }

  // 6. Mobile Drawer Controller
  function initMobileDrawer() {
    const openBtn = document.getElementById("open-mobile-drawer");
    const closeBtn = document.getElementById("close-mobile-drawer");
    const drawer = document.getElementById("mobile-drawer");
    const backdrop = document.getElementById("mobile-drawer-backdrop");
    if (!drawer || !backdrop) return;

    const toggle = (show) => {
      drawer.classList.toggle("open", show);
      backdrop.classList.toggle("open", show);
    };
    if (openBtn) openBtn.addEventListener("click", () => toggle(true));
    if (closeBtn) closeBtn.addEventListener("click", () => toggle(false));
    backdrop.addEventListener("click", () => toggle(false));
  }

  // 7. Client-Side WebCrypto SHA-256 Pre-Flight Scanner & 5-Stage Upload Pipeline
  function initUploadScanner() {
    const form = document.getElementById("upload-form");
    const input = document.getElementById("file");
    const dropzone = document.getElementById("upload-dropzone");
    if (!form || !input || !dropzone) return;

    const nameEl = document.getElementById("selected-file-name");
    const metaEl = document.getElementById("selected-file-meta");
    const hashEl = document.getElementById("client-hash-preview");
    const hashHidden = document.getElementById("client_sha256");
    const steps = Array.from(document.querySelectorAll(".pipeline-step"));

    function setStepState(activeIdx) {
      steps.forEach((s, idx) => {
        s.classList.toggle("done", idx < activeIdx);
        s.classList.toggle("active", idx === activeIdx);
      });
    }

    async function handleFile(file) {
      if (!file) return;
      nameEl.textContent = file.name;
      const kb = file.size < 1024 * 1024
        ? `${(file.size / 1024).toFixed(1)} KB`
        : `${(file.size / (1024 * 1024)).toFixed(2)} MB`;
      metaEl.textContent = `${kb} • ${file.type || "Binary Stream"}`;

      dropzone.classList.add("scanning");
      hashEl.textContent = "Computing WebCrypto SHA-256 fingerprint...";
      setStepState(0);

      try {
        if (window.crypto && window.crypto.subtle) {
          const buf = await file.arrayBuffer();
          const digest = await window.crypto.subtle.digest("SHA-256", buf);
          const hex = Array.from(new Uint8Array(digest))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("");
          hashHidden.value = hex;
          hashEl.textContent = hex;
          setStepState(1);
        } else {
          hashEl.textContent = "Server-side SHA-256 will compute on upload";
        }
      } catch {
        hashEl.textContent = "Server-side SHA-256 will compute on upload";
      } finally {
        setTimeout(() => dropzone.classList.remove("scanning"), 650);
      }
    }

    input.addEventListener("change", () => {
      if (input.files && input.files[0]) handleFile(input.files[0]);
    });

    ["dragenter", "dragover"].forEach((ev) => {
      dropzone.addEventListener(ev, (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
      });
    });
    ["dragleave", "drop"].forEach((ev) => {
      dropzone.addEventListener(ev, (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
      });
    });
    dropzone.addEventListener("drop", (e) => {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files[0]) {
        input.files = files;
        handleFile(files[0]);
      }
    });

    form.addEventListener("submit", () => {
      const btn = document.getElementById("upload-submit-btn");
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Encrypting (AES-256-GCM + RSA-2048)...";
      }
      dropzone.classList.add("scanning");
      let stage = 1;
      const timer = setInterval(() => {
        stage++;
        if (stage >= steps.length) {
          clearInterval(timer);
        } else {
          setStepState(stage);
        }
      }, 280);
    });
  }

  // 8. Interactive 6-Box OTP Input + Countdown Timer
  function initOtpWidgets() {
    const grid = document.querySelector(".otp-grid");
    const hidden = document.getElementById("otp-hidden");
    if (grid && hidden) {
      const inputs = Array.from(grid.querySelectorAll(".otp-digit"));
      const sync = () => {
        hidden.value = inputs.map((i) => i.value.replace(/\D/g, "")).join("");
      };

      inputs.forEach((inp, idx) => {
        inp.addEventListener("input", () => {
          inp.value = inp.value.replace(/\D/g, "").slice(-1);
          sync();
          if (inp.value && idx < inputs.length - 1) inputs[idx + 1].focus();
        });
        inp.addEventListener("keydown", (e) => {
          if (e.key === "Backspace" && !inp.value && idx > 0) {
            inputs[idx - 1].focus();
          }
        });
        inp.addEventListener("paste", (e) => {
          const text = (e.clipboardData || window.clipboardData)
            .getData("text")
            .replace(/\D/g, "")
            .slice(0, 6);
          if (text) {
            e.preventDefault();
            text.split("").forEach((ch, i) => {
              if (inputs[i]) inputs[i].value = ch;
            });
            sync();
            const target = inputs[Math.min(text.length, inputs.length - 1)];
            if (target) target.focus();
          }
        });
      });
    }

    const countdownEl = document.getElementById("otp-countdown");
    if (countdownEl) {
      let secs = parseInt(countdownEl.dataset.seconds || "300", 10);
      const render = () => {
        const m = Math.floor(secs / 60);
        const s = secs % 60;
        countdownEl.textContent = `${m}:${String(s).padStart(2, "0")}`;
      };
      render();
      const iv = setInterval(() => {
        secs = Math.max(0, secs - 1);
        render();
        if (secs === 0) clearInterval(iv);
      }, 1000);
    }
  }

  // 9. Animated Live Blockchain Chain Verification Sweep
  window.runLiveChainVerify = async function (btn) {
    const cards = Array.from(document.querySelectorAll(".block-card"));
    const banner = document.getElementById("live-verify-banner");
    const merkleEl = document.getElementById("live-merkle-root");
    if (btn) {
      btn.disabled = true;
      btn.textContent = "Scanning Blocks...";
    }

    // Visual sweep animation across blocks
    for (let i = 0; i < Math.min(cards.length, 10); i++) {
      cards[i].classList.add("verifying");
      await new Promise((r) => setTimeout(r, 95));
      cards[i].classList.remove("verifying");
    }

    try {
      const res = await fetch("/api/blockchain/verify");
      const data = await res.json();
      if (merkleEl && data.merkle_root) {
        merkleEl.textContent = data.merkle_root;
      }
      if (banner) {
        banner.className = `flash ${data.valid ? "flash-success" : "flash-error"}`;
        banner.innerHTML = data.valid
          ? `<span><strong>Live Cryptographic Audit Passed:</strong> ${data.valid_count}/${data.total_blocks} blocks verified (SHA-256 chain + ECDSA P-256 signatures).</span>`
          : `<span><strong>Tampering Detected:</strong> ${(data.issues || []).join(" | ")}</span>`;
      }
      window.showVaultToast(
        data.valid
          ? `All ${data.total_blocks} blocks cryptographically verified ✓`
          : "Chain integrity anomaly detected!"
      );
    } catch {
      window.showVaultToast("Unable to reach verification API");
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "Live Re-verify Chain";
      }
    }
  };

  // 10. Instant File Search & Filter
  function initFileSearch() {
    const search = document.getElementById("file-search-input");
    const backendFilter = document.getElementById("file-backend-filter");
    const cards = Array.from(document.querySelectorAll("[data-file-card]"));
    if (!search || !cards.length) return;

    const apply = () => {
      const q = (search.value || "").trim().toLowerCase();
      const b = (backendFilter && backendFilter.value) || "";
      cards.forEach((c) => {
        const name = (c.dataset.filename || "").toLowerCase();
        const hash = (c.dataset.hash || "").toLowerCase();
        const backend = (c.dataset.backend || "").toLowerCase();
        const matchQ = !q || name.includes(q) || hash.includes(q);
        const matchB = !b || backend === b.toLowerCase();
        c.style.display = matchQ && matchB ? "" : "none";
      });
    };
    search.addEventListener("input", apply);
    if (backendFilter) backendFilter.addEventListener("change", apply);
  }

  // 11. Animate Posture Radial Gauge on Load
  function initPostureGauges() {
    document.querySelectorAll(".gauge-fill[data-score]").forEach((circle) => {
      const score = Math.max(0, Math.min(100, parseFloat(circle.dataset.score || "0")));
      const r = parseFloat(circle.getAttribute("r") || "46");
      const circ = 2 * Math.PI * r;
      circle.style.strokeDasharray = `${circ}`;
      circle.style.strokeDashoffset = `${circ}`;
      requestAnimationFrame(() => {
        setTimeout(() => {
          circle.style.strokeDashoffset = `${circ * (1 - score / 100)}`;
        }, 120);
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initCyberMesh();
    initPasswordMeters();
    initMobileDrawer();
    initUploadScanner();
    initOtpWidgets();
    initFileSearch();
    initPostureGauges();
  });
})();
