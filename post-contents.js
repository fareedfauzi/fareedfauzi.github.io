const article = document.querySelector('.reading-content');
const prose = article?.querySelector('.prose');
const headings = prose?.querySelectorAll('h1[id], h2[id], h3[id], h4[id], h5[id], h6[id]');

if (headings?.length) {
  const desktop = window.matchMedia('(min-width: 1000px)');
  const layout = document.createElement('div');
  layout.className = 'post-layout';

  const contents = document.createElement('details');
  contents.className = 'post-contents';
  contents.open = desktop.matches;

  const summary = document.createElement('summary');
  summary.innerHTML = '<svg class="icon" aria-hidden="true" focusable="false"><use href="/assets/icons/fontawesome.svg#chevron-down"></use></svg> On this page';

  const navigation = document.createElement('nav');
  navigation.setAttribute('aria-label', 'Table of contents');

  const list = document.createElement('ul');
  const baseLevel = Math.min(...Array.from(headings, heading => Number(heading.tagName[1])));

  for (const heading of headings) {
    const item = document.createElement('li');
    item.style.setProperty('--depth', Math.min(Number(heading.tagName[1]) - baseLevel, 3));
    const link = document.createElement('a');
    link.href = '#' + encodeURIComponent(heading.id);
    link.textContent = heading.textContent.trim();
    item.append(link);
    list.append(item);
  }

  navigation.append(list);
  contents.append(summary, navigation);
  prose.before(layout);
  layout.append(prose, contents);
  article.classList.add('has-contents');

  desktop.addEventListener('change', event => {
    contents.open = event.matches;
  });

  list.addEventListener('click', event => {
    if (!desktop.matches && event.target.closest('a')) {
      summary.focus({ preventScroll: true });
      contents.open = false;
    }
  });
}
