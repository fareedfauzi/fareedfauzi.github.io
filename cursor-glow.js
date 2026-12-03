const glowPreference = window.matchMedia('(any-hover: hover) and (prefers-reduced-motion: no-preference)');
const pageBody = document.body;
let glowFrame = 0;
let cursorX = 0;
let cursorY = 0;

function hideGlow() {
  cancelAnimationFrame(glowFrame);
  glowFrame = 0;
  pageBody.classList.remove('cursor-glow-visible');
}

function followCursor(event) {
  if (!glowPreference.matches || event.pointerType !== 'mouse') return;

  cursorX = event.clientX;
  cursorY = event.clientY;
  if (glowFrame) return;

  glowFrame = requestAnimationFrame(() => {
    pageBody.style.setProperty('--cursor-glow-x', cursorX + 'px');
    pageBody.style.setProperty('--cursor-glow-y', cursorY + 'px');
    pageBody.classList.add('cursor-glow-visible');
    glowFrame = 0;
  });
}

window.addEventListener('pointermove', followCursor, { passive: true });
document.documentElement.addEventListener('pointerleave', hideGlow);
window.addEventListener('blur', hideGlow);
glowPreference.addEventListener('change', hideGlow);
