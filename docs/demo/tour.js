'use strict';

const links = [...document.querySelectorAll('nav a')];
const panels = [...document.querySelectorAll('section')];

try {
  const [day, accent] = JSON.parse(localStorage.getItem('nyxara-site') || '[]');
  document.body.classList.toggle('day', day === true);
  if (['Violet', 'Amber'].includes(accent)) document.body.classList.add(accent);
} catch {
  // Keep the default palette when browser storage is unavailable.
}

function showStep(focus) {
  if (viewer?.open) viewer.close();
  const active = links.find(link => link.hash === location.hash) || links[0];
  for (const link of links) {
    if (link === active) link.setAttribute('aria-current', 'step');
    else link.removeAttribute('aria-current');
  }
  for (const panel of panels) panel.hidden = '#' + panel.id !== active.hash;
  if (focus) {
    document.querySelector('section:not([hidden]) h2').focus({preventScroll: true});
    document.querySelector('nav').scrollIntoView({block: 'nearest'});
  }
}

const viewer = document.querySelector('dialog');
const zoom = viewer.querySelector('.zoom');
viewer.querySelector('button').addEventListener('click', () => viewer.close());
showStep(false);
window.addEventListener('hashchange', () => showStep(true));

// Start on the relevant part of the 1440 × 1050 capture on narrow screens.
function frameScreenshot(step) {
  const isDialog = step === 'response';
  const center = isDialog ? 720 : step === 'dashboard' ? 405 : 1130;
  zoom.scrollTo(center - zoom.clientWidth / 2, isDialog ? 525 - zoom.clientHeight / 2 : 0);
}

function loadScreenshot(screen) {
  const image = new Image();
  image.alt = screen.querySelector('img').alt;
  const status = document.createElement('p');
  status.setAttribute('role', 'status');
  status.textContent = 'Loading screenshot…';
  zoom.replaceChildren(status);
  image.onload = () => {
    if (!viewer.open || !zoom.contains(status)) return;
    zoom.replaceChildren(image);
    frameScreenshot(screen.closest('section').id);
  };
  image.onerror = () => {
    if (!viewer.open || !zoom.contains(status)) return;
    status.textContent = 'The full screenshot could not load. Check your connection or close this view to continue the demo.';
    const retry = document.createElement('button');
    retry.type = 'button';
    retry.textContent = 'Try again';
    retry.onclick = () => {
      zoom.focus();
      loadScreenshot(screen);
    };
    zoom.append(retry);
  };
  image.src = screen.href;
}

for (const screen of document.querySelectorAll('.screen')) {
  screen.addEventListener('click', event => {
    if (!viewer.showModal || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    viewer.showModal();
    loadScreenshot(screen);
  });
}
