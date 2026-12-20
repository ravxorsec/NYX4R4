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

showStep(false);
window.addEventListener('hashchange', () => showStep(true));

const viewer = document.querySelector('dialog');
const zoom = viewer.querySelector('.zoom');
viewer.querySelector('button').addEventListener('click', () => viewer.close());
for (const screen of document.querySelectorAll('.screen')) {
  screen.addEventListener('click', event => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const image = new Image();
    image.alt = screen.querySelector('img').alt;
    image.src = screen.href;
    zoom.replaceChildren(image);
    viewer.showModal();
    zoom.scrollTo(0, 0);
  });
}
window.addEventListener('hashchange', () => viewer.close());
