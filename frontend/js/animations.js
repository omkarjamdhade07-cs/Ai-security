/**
 * animations.js — Team Mavericks AI Security Testing Platform
 *
 * Handles all runtime animation logic:
 *  1. Scroll-triggered entrance via IntersectionObserver
 *  2. Metric / stat number roll-up (count from 0 → target)
 *  3. Button ripple effect on click
 *  4. Hero canvas particle field
 *  5. Attack item stagger index assignment
 *  6. Scan-active border on progress card
 *  7. Typewriter console log effect
 */

'use strict';

/* ══════════════════════════════════════════════════════════════════════════
   1. SCROLL-TRIGGERED ENTRANCE
   Tags elements with .anim-hidden; IntersectionObserver flips to .anim-visible
   ══════════════════════════════════════════════════════════════════════════ */
const ScrollAnimator = (() => {
  const SELECTOR = [
    '.card', '.risk-card', '.stat-item', '.step-item',
    '.chart-card', '.metric-card', '.result-summary-card',
    '.settings-section', '.table-card', '.attack-item',
    '.hero-text', '.hero-visual',
    'section h2', '.section-sub',
  ].join(', ');

  function init() {
    if (!('IntersectionObserver' in window)) return;

    // Mark eligible elements as hidden unless they're already in viewport
    document.querySelectorAll(SELECTOR).forEach((el, i) => {
      // Skip elements inside the sidebar (they animate separately)
      if (el.closest('.sidebar')) return;
      // Skip elements that already have a specific animation class
      if (el.classList.contains('fade-in')) return;

      el.classList.add('anim-hidden');

      // Alternate direction for visual interest
      if (el.classList.contains('hero-visual')) el.classList.add('from-right');
      else if (el.classList.contains('chart-card') && i % 2 === 1) el.classList.add('from-right');
    });

    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            entry.target.classList.add('anim-visible');
            observer.unobserve(entry.target); // only animate once
          }
        });
      },
      { threshold: 0.08, rootMargin: '0px 0px -40px 0px' }
    );

    document.querySelectorAll('.anim-hidden').forEach(el => observer.observe(el));
  }

  return { init };
})();


/* ══════════════════════════════════════════════════════════════════════════
   2. NUMBER ROLL-UP  (animates integers from 0 → target value)
   Call: NumberRoller.roll(element, targetValue, duration?)
   ══════════════════════════════════════════════════════════════════════════ */
const NumberRoller = (() => {
  function easeOutQuart(t) {
    return 1 - Math.pow(1 - t, 4);
  }

  function roll(el, target, duration = 900) {
    if (!el) return;
    const start  = performance.now();
    const from   = 0;
    const suffix = el.dataset.suffix || '';   // e.g. '/100'
    const prefix = el.dataset.prefix || '';   // e.g. '+' or '-'

    el.classList.add('counting');

    function tick(now) {
      const elapsed  = now - start;
      const progress = Math.min(elapsed / duration, 1);
      const value    = Math.round(from + (target - from) * easeOutQuart(progress));
      el.textContent = prefix + value + suffix;

      if (progress < 1) {
        requestAnimationFrame(tick);
      } else {
        el.classList.remove('counting');
      }
    }

    requestAnimationFrame(tick);
  }

  /**
   * Auto-roll: scans for elements with data-roll attribute and animates them
   * when they enter the viewport.
   */
  function initAutoRoll() {
    if (!('IntersectionObserver' in window)) return;

    const obs = new IntersectionObserver(entries => {
      entries.forEach(entry => {
        if (!entry.isIntersecting) return;
        const el  = entry.target;
        const val = parseInt(el.dataset.roll, 10);
        if (!isNaN(val)) roll(el, val);
        obs.unobserve(el);
      });
    }, { threshold: 0.3 });

    document.querySelectorAll('[data-roll]').forEach(el => obs.observe(el));
  }

  return { roll, initAutoRoll };
})();


/* ══════════════════════════════════════════════════════════════════════════
   3. BUTTON RIPPLE
   Attaches a click listener to every .btn element
   ══════════════════════════════════════════════════════════════════════════ */
const RippleEffect = (() => {
  function attach(btn) {
    btn.addEventListener('click', function (e) {
      const rect   = btn.getBoundingClientRect();
      const size   = Math.max(rect.width, rect.height);
      const x      = e.clientX - rect.left - size / 2;
      const y      = e.clientY - rect.top  - size / 2;

      const ripple = document.createElement('span');
      ripple.className = 'btn-ripple';
      ripple.style.cssText = `width:${size}px;height:${size}px;left:${x}px;top:${y}px;`;
      btn.appendChild(ripple);
      ripple.addEventListener('animationend', () => ripple.remove());
    });
  }

  function init() {
    document.querySelectorAll('.btn').forEach(attach);

    // Watch for dynamically added buttons
    const mo = new MutationObserver(mutations => {
      mutations.forEach(m => m.addedNodes.forEach(node => {
        if (node.nodeType !== 1) return;
        if (node.classList?.contains('btn')) attach(node);
        node.querySelectorAll?.('.btn').forEach(attach);
      }));
    });
    mo.observe(document.body, { childList: true, subtree: true });
  }

  return { init };
})();


/* ══════════════════════════════════════════════════════════════════════════
   4. HERO PARTICLE FIELD (landing page only)
   Lightweight canvas dot network — no external library needed.
   ══════════════════════════════════════════════════════════════════════════ */
const HeroParticles = (() => {
  const PARTICLE_COUNT = 55;
  const MAX_DIST       = 130;
  const COLOR          = '88,166,255';

  function init() {
    const hero = document.querySelector('.hero');
    if (!hero) return;

    const canvas = document.createElement('canvas');
    canvas.id = 'heroParticles';
    canvas.setAttribute('aria-hidden', 'true');
    hero.insertBefore(canvas, hero.firstChild);

    const ctx  = canvas.getContext('2d');
    let W, H, particles, raf;

    function resize() {
      W = canvas.width  = hero.offsetWidth;
      H = canvas.height = hero.offsetHeight;
    }

    function makeParticle() {
      return {
        x:  Math.random() * W,
        y:  Math.random() * H,
        vx: (Math.random() - .5) * .4,
        vy: (Math.random() - .5) * .4,
        r:  Math.random() * 1.8 + .8,
      };
    }

    function initParticles() {
      particles = Array.from({ length: PARTICLE_COUNT }, makeParticle);
    }

    function draw() {
      ctx.clearRect(0, 0, W, H);

      particles.forEach(p => {
        // Move
        p.x += p.vx;
        p.y += p.vy;
        if (p.x < 0) p.x = W;
        if (p.x > W) p.x = 0;
        if (p.y < 0) p.y = H;
        if (p.y > H) p.y = 0;

        // Dot
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${COLOR},.6)`;
        ctx.fill();
      });

      // Connect close particles
      for (let i = 0; i < particles.length; i++) {
        for (let j = i + 1; j < particles.length; j++) {
          const dx   = particles[i].x - particles[j].x;
          const dy   = particles[i].y - particles[j].y;
          const dist = Math.sqrt(dx * dx + dy * dy);
          if (dist < MAX_DIST) {
            ctx.beginPath();
            ctx.moveTo(particles[i].x, particles[i].y);
            ctx.lineTo(particles[j].x, particles[j].y);
            ctx.strokeStyle = `rgba(${COLOR},${(1 - dist / MAX_DIST) * .18})`;
            ctx.lineWidth   = .7;
            ctx.stroke();
          }
        }
      }

      raf = requestAnimationFrame(draw);
    }

    // Pause when tab is hidden to save CPU
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) cancelAnimationFrame(raf);
      else draw();
    });

    resize();
    initParticles();
    draw();
    window.addEventListener('resize', () => { resize(); initParticles(); });
  }

  return { init };
})();


/* ══════════════════════════════════════════════════════════════════════════
   5. ATTACK ITEM STAGGER INDEX
   Assigns CSS --i variable so each item gets a sequential delay.
   Called after renderAttackResults() populates the DOM.
   ══════════════════════════════════════════════════════════════════════════ */
function assignAttackItemDelays() {
  document.querySelectorAll('.attack-item').forEach((el, i) => {
    el.style.setProperty('--i', i);
  });
}


/* ══════════════════════════════════════════════════════════════════════════
   6. SCAN-ACTIVE BORDER
   Adds/removes the animated gradient border while a test is running.
   ══════════════════════════════════════════════════════════════════════════ */
function setScanActive(active) {
  const card = document.getElementById('progressSection');
  if (!card) return;
  card.classList.toggle('scan-active-border', active);
}


/* ══════════════════════════════════════════════════════════════════════════
   7. METRIC CARD NUMBER ROLL-UP
   Hooks into the existing dashboard data load — reads the final text
   content of metric value elements and rolls from 0 to that number.
   ══════════════════════════════════════════════════════════════════════════ */
function rollMetricCards() {
  const ids = ['metricScore', 'metricTotal', 'metricVulns', 'metricCritical',
               'gaugeScore', 'statTotal', 'statSafe', 'statVuln', 'statCritical'];
  ids.forEach(id => {
    const el  = document.getElementById(id);
    if (!el) return;
    const raw = parseInt(el.textContent, 10);
    if (!isNaN(raw) && raw > 0) {
      // Small delay per card for stagger feel
      const delay = ids.indexOf(id) * 80;
      setTimeout(() => NumberRoller.roll(el, raw, 800), delay);
    }
  });
}


/* ══════════════════════════════════════════════════════════════════════════
   8. TYPEWRITER EFFECT for console log lines
   Call: typewriterLog(containerEl, text, cssClass, delay?)
   ══════════════════════════════════════════════════════════════════════════ */
function typewriterLog(container, text, cssClass = 'log-text', charDelay = 8) {
  const line = document.createElement('div');
  line.className = 'log-line';

  const timeSpan = document.createElement('span');
  timeSpan.className = 'log-time';
  timeSpan.textContent = new Date().toLocaleTimeString('en-US', { hour12: false });
  line.appendChild(timeSpan);

  const textSpan = document.createElement('span');
  textSpan.className = cssClass;
  line.appendChild(textSpan);

  container.appendChild(line);
  container.scrollTop = container.scrollHeight;

  let i = 0;
  const interval = setInterval(() => {
    textSpan.textContent += text[i++] || '';
    if (i >= text.length) {
      clearInterval(interval);
      container.scrollTop = container.scrollHeight;
    }
  }, charDelay);
}


/* ══════════════════════════════════════════════════════════════════════════
   9. SCORE RING DRAW ANIMATION (results summary cards big numbers)
   ══════════════════════════════════════════════════════════════════════════ */
function animateBigNumbers() {
  const bigs = document.querySelectorAll('.big-number');
  bigs.forEach((el, i) => {
    const raw = parseInt(el.textContent, 10);
    if (!isNaN(raw)) {
      el.textContent = '0';
      setTimeout(() => NumberRoller.roll(el, raw, 700), i * 100 + 200);
    }
  });
}


/* ══════════════════════════════════════════════════════════════════════════
   10. STAGGER GRID CHILDREN
   Utility: add .anim-hidden + stagger delays to children of a container.
   ══════════════════════════════════════════════════════════════════════════ */
function staggerChildren(selector, childSelector = ':scope > *') {
  document.querySelectorAll(selector).forEach(parent => {
    parent.classList.add('stagger-parent');
    parent.querySelectorAll(childSelector).forEach(child => {
      if (!child.classList.contains('anim-hidden')) {
        child.classList.add('anim-hidden');
      }
    });
  });
}


/* ══════════════════════════════════════════════════════════════════════════
   GLOBAL INIT
   ══════════════════════════════════════════════════════════════════════════ */
document.addEventListener('DOMContentLoaded', () => {
  // Always init these on every page
  ScrollAnimator.init();
  RippleEffect.init();
  NumberRoller.initAutoRoll();
  HeroParticles.init();    // no-op on non-landing pages

  // Stagger the risk cards grid and features grid (landing page)
  staggerChildren('.risk-grid', '.risk-card');
  staggerChildren('.steps-timeline', '.step-item');

  // Results page: animate big numbers after a tick (data is already rendered)
  const page = window.location.pathname.split('/').pop() || 'index.html';
  if (page === 'results.html') {
    setTimeout(animateBigNumbers, 300);
    setTimeout(assignAttackItemDelays, 100);
  }

  // Dashboard page: roll metric cards after JS populates them
  // Hook into the existing AISec global — dashboard.js calls initDashboardPage
  // We patch via a small observer so we don't need to modify dashboard.js
  if (page === 'dashboard.html' || page === '') {
    const observer = new MutationObserver(() => {
      const score = document.getElementById('metricScore');
      if (score && score.textContent !== '—') {
        observer.disconnect();
        setTimeout(rollMetricCards, 100);
      }
    });
    const target = document.getElementById('metricScore');
    if (target) observer.observe(target, { childList: true, characterData: true, subtree: true });
  }
});

/* ── Expose utilities for dashboard.js to use ── */
window.AnimUtils = {
  rollMetricCards,
  animateBigNumbers,
  assignAttackItemDelays,
  setScanActive,
  typewriterLog,
  NumberRoller,
};
