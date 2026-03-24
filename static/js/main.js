/**
 * main.js — TripleThreat Security Lab visual effects + interactions
 *
 * 1. Particle network background (canvas, color synced to mode)
 * 2. Mode toggle with cinematic transition overlay
 * 3. Copy-to-clipboard on .copy-btn elements
 * 4. Toast notification system (window.toast)
 * 5. Button ripple effect
 * 6. Card entrance stagger
 * 7. Stat counter animation (window.animateCount)
 */

(function () {
  'use strict';

  const isVuln    = document.body.classList.contains('mode-vulnerable');
  const isPartial = document.body.classList.contains('mode-partial');

  // ── 1. Particle network ────────────────────────────────────────────
  (function initParticles() {
    const canvas = document.createElement('canvas');
    canvas.id = 'bg-canvas';
    document.body.prepend(canvas);

    const ctx = canvas.getContext('2d');
    let W, H, pts;

    // Color switches with mode
    const R = isVuln ? '248,81,73' : isPartial ? '210,153,34' : '63,185,80';

    function resize() {
      W = canvas.width  = window.innerWidth;
      H = canvas.height = window.innerHeight;
    }

    function spawn() {
      pts = Array.from({ length: 45 }, () => ({
        x:  Math.random() * W,
        y:  Math.random() * H,
        vx: (Math.random() - 0.5) * 0.28,
        vy: (Math.random() - 0.5) * 0.28,
        r:  Math.random() * 1.4 + 0.4,
      }));
    }

    function frame() {
      ctx.clearRect(0, 0, W, H);

      // Move + wrap
      for (const p of pts) {
        p.x = (p.x + p.vx + W) % W;
        p.y = (p.y + p.vy + H) % H;
      }

      // Connections
      for (let i = 0; i < pts.length; i++) {
        for (let j = i + 1; j < pts.length; j++) {
          const dx   = pts[i].x - pts[j].x;
          const dy   = pts[i].y - pts[j].y;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < 160) {
            ctx.beginPath();
            ctx.moveTo(pts[i].x, pts[i].y);
            ctx.lineTo(pts[j].x, pts[j].y);
            ctx.strokeStyle = `rgba(${R}, ${0.18 * (1 - dist / 160)})`;
            ctx.lineWidth = 0.6;
            ctx.stroke();
          }
        }
      }

      // Nodes
      for (const p of pts) {
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${R}, 0.5)`;
        ctx.fill();
      }

      requestAnimationFrame(frame);
    }

    resize();
    spawn();
    window.addEventListener('resize', () => { resize(); spawn(); });
    frame();
  })();


  // ── 2. Toast system ────────────────────────────────────────────────
  const toastContainer = document.createElement('div');
  toastContainer.id = 'toast-container';
  document.body.appendChild(toastContainer);

  window.toast = function (message, type = 'info', duration = 3500) {
    const el = document.createElement('div');
    el.className = `toast toast-${type}`;
    el.textContent = message;
    toastContainer.appendChild(el);

    requestAnimationFrame(() => {
      requestAnimationFrame(() => el.classList.add('toast-show'));
    });

    setTimeout(() => {
      el.classList.remove('toast-show');
      el.classList.add('toast-hide');
      setTimeout(() => el.remove(), 320);
    }, duration);
  };


  // ── 3. 3-way mode selector ──────────────────────────────────────────
  document.querySelectorAll('.mode-opt').forEach(btn => {
    btn.addEventListener('click', async function () {
      const newMode = this.dataset.mode;
      if (this.classList.contains('active')) return;  // already active

      const labels = { vulnerable: 'VULNERABLE MODE', partial: 'PARTIAL MODE', secure: 'SECURE MODE' };
      const clsMap = { vulnerable: 'vuln', partial: 'part', secure: 'sec' };
      const label  = labels[newMode];
      const cls    = clsMap[newMode];

      // Disable all buttons during transition
      document.querySelectorAll('.mode-opt').forEach(b => b.disabled = true);

      // Build overlay
      const overlay = document.createElement('div');
      overlay.className = 'mode-transition';
      overlay.innerHTML = `
        <div class="mode-transition-inner">
          <div class="mode-transition-label">Switching to</div>
          <div class="mode-transition-mode ${cls}">${label}</div>
          <div class="mode-transition-dots">· · ·</div>
        </div>`;
      document.body.appendChild(overlay);

      requestAnimationFrame(() => {
        requestAnimationFrame(() => overlay.classList.add('show'));
      });

      try {
        const res = await fetch('/api/mode', {
          method:  'POST',
          headers: { 'Content-Type': 'application/json' },
          body:    JSON.stringify({ mode: newMode }),
        });

        if (res.ok) {
          await new Promise(r => setTimeout(r, 700));
          window.location.reload();
        } else {
          overlay.remove();
          toast('Mode switch failed.', 'danger');
        }
      } catch (err) {
        overlay.remove();
        toast('Connection error.', 'danger');
      } finally {
        document.querySelectorAll('.mode-opt').forEach(b => b.disabled = false);
      }
    });
  });


  // ── 4. Copy-to-clipboard ───────────────────────────────────────────
  document.querySelectorAll('.copy-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const text = btn.dataset.copy;
      if (!text) return;

      const finish = () => {
        btn.textContent = 'Copied!';
        btn.classList.add('copied');
        toast('Payload copied to clipboard', 'warn', 2000);
        setTimeout(() => {
          btn.textContent = 'Copy';
          btn.classList.remove('copied');
        }, 2000);
      };

      navigator.clipboard
        ? navigator.clipboard.writeText(text).then(finish).catch(() => fallbackCopy(text, finish))
        : fallbackCopy(text, finish);
    });
  });

  function fallbackCopy(text, cb) {
    const ta = Object.assign(document.createElement('textarea'), {
      value: text,
      style: 'position:fixed;opacity:0;',
    });
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    cb();
  }


  // ── 5. Button ripple ───────────────────────────────────────────────
  document.querySelectorAll('.btn').forEach(btn => {
    btn.addEventListener('click', function (e) {
      const rect   = this.getBoundingClientRect();
      const size   = Math.max(rect.width, rect.height);
      const ripple = document.createElement('span');
      Object.assign(ripple.style, {
        width:  size + 'px',
        height: size + 'px',
        left:   (e.clientX - rect.left - size / 2) + 'px',
        top:    (e.clientY - rect.top  - size / 2) + 'px',
      });
      ripple.className = 'ripple';
      this.appendChild(ripple);
      ripple.addEventListener('animationend', () => ripple.remove());
    });
  });




  // ── 7. Stat counter animation (exposed globally for dashboard) ─────
  window.animateCount = function (el, target, duration) {
    duration = duration || 550;
    const from    = parseInt(el.textContent) || 0;
    const diff    = target - from;
    if (diff === 0) return;
    const start   = performance.now();

    function tick(now) {
      const t = Math.min((now - start) / duration, 1);
      // ease-out cubic
      const ease = 1 - Math.pow(1 - t, 3);
      el.textContent = Math.round(from + diff * ease);
      if (t < 1) {
        requestAnimationFrame(tick);
      } else {
        el.textContent = target;
        el.classList.add('stat-pop');
        el.addEventListener('animationend', () => el.classList.remove('stat-pop'), { once: true });
      }
    }
    requestAnimationFrame(tick);
  };

  // On first load: animate stat numbers counting up from 0
  // Defer so the DOM has fully painted before we zero out the numbers
  window.addEventListener('load', () => {
    ['stat-total', 'stat-attacks', 'stat-successes', 'stat-blocked'].forEach(id => {
      const el = document.getElementById(id);
      if (!el) return;
      const target = parseInt(el.textContent) || 0;
      if (target === 0) return;
      el.textContent = '0';
      window.animateCount(el, target, 700);
    });
  });

})();
