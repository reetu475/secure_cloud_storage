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

  // 2. Subtle Sky-Blue Encrypted Mesh Network Canvas
  function initCyberMesh() {
    const canvas = document.getElementById("cyber-canvas");
    if (!canvas) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

    const ctx = canvas.getContext("2d");
    let width = 0;
    let height = 0;
    let nodes = [];
    let packets = [];
    const pointer = { x: -999, y: -999 };

    function resize() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const count = width < 768 ? 22 : 42;
      nodes = Array.from({ length: count }, () => ({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.35,
        vy: (Math.random() - 0.5) * 0.35,
        r: Math.random() * 2.2 + 1.4,
      }));
      packets = [];
    }

    window.addEventListener("resize", resize);
    window.addEventListener("pointermove", (e) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
    });
    resize();

    function tick() {
      ctx.clearRect(0, 0, width, height);
      const maxDist = width < 768 ? 115 : 155;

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
          const dist = Math.hypot(dx, dy);
          if (dist < maxDist) {
            const alpha = (1 - dist / maxDist) * 0.22;
            ctx.strokeStyle = `rgba(14, 165, 233, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();

            if (packets.length < 14 && Math.random() < 0.0025) {
              packets.push({ a, b, t: 0, speed: 0.012 + Math.random() * 0.01 });
            }
          }
        }

        // Pointer subtle link
        const pDist = Math.hypot(a.x - pointer.x, a.y - pointer.y);
        if (pDist < 140) {
          ctx.strokeStyle = `rgba(2, 132, 199, ${((1 - pDist / 140) * 0.3).toFixed(3)})`;
          ctx.lineWidth = 1.2;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(pointer.x, pointer.y);
          ctx.stroke();
        }

        // Draw node
        ctx.fillStyle = "rgba(2, 132, 199, 0.34)";
        ctx.beginPath();
        ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
        ctx.fill();
      }

      // Draw encrypted data packets flowing along edges
      for (let k = packets.length - 1; k >= 0; k--) {
        const p = packets[k];
        p.t += p.speed;
        if (p.t >= 1) {
          packets.splice(k, 1);
          continue;
        }
        const px = p.a.x + (p.b.x - p.a.x) * p.t;
        const py = p.a.y + (p.b.y - p.a.y) * p.t;
        ctx.fillStyle = "rgba(14, 165, 233, 0.85)";
        ctx.beginPath();
        ctx.arc(px, py, 2.6, 0, Math.PI * 2);
        ctx.fill();
      }

      requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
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
