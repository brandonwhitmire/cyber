(function () {
  var pageCache = new Map();
  var previewSeq = 0;

  function decodeHash(hash) {
    if (!hash) {
      return '';
    }
    try {
      return decodeURIComponent(hash.replace(/^#/, ''));
    } catch (e) {
      return hash.replace(/^#/, '');
    }
  }

  function parseLink(anchor) {
    try {
      return new URL(anchor.getAttribute('href'), location.href);
    } catch (e) {
      return null;
    }
  }

  function isMarkedRef(anchor) {
    var url = parseLink(anchor);
    return !!(url && url.searchParams.get('ref-preview') === '1');
  }

  function cleanMarkedUrl(url) {
    url.searchParams.delete('ref-preview');
    return url.href;
  }

  function pageFetchUrl(url) {
    return location.origin + url.pathname;
  }

  function headingLevel(el) {
    if (!el || !el.tagName) {
      return null;
    }
    var match = /^H([1-6])$/.exec(el.tagName);
    return match ? Number(match[1]) : null;
  }

  function extractContent(article, hash) {
    if (!hash) {
      return article.innerHTML;
    }
    var start = article.querySelector('#' + CSS.escape(hash));
    if (!start) {
      return null;
    }
    var wrap = document.createElement('div');
    wrap.appendChild(start.cloneNode(true));
    var level = headingLevel(start);
    if (level === null) {
      return wrap.innerHTML;
    }
    var node = start.nextElementSibling;
    while (node) {
      var nextLevel = headingLevel(node);
      if (nextLevel !== null && nextLevel <= level) {
        break;
      }
      wrap.appendChild(node.cloneNode(true));
      node = node.nextElementSibling;
    }
    return wrap.innerHTML;
  }

  function absolutize(root, baseUrl) {
    root.querySelectorAll('[href]').forEach(function (el) {
      var href = el.getAttribute('href');
      if (!href || href.charAt(0) === '#' || /^(mailto:|tel:|javascript:)/i.test(href)) {
        return;
      }
      try {
        el.setAttribute('href', new URL(href, baseUrl).href);
      } catch (e) {}
    });
    root.querySelectorAll('[src]').forEach(function (el) {
      var src = el.getAttribute('src');
      if (!src || /^(data:|blob:)/i.test(src)) {
        return;
      }
      try {
        el.setAttribute('src', new URL(src, baseUrl).href);
      } catch (e) {}
    });
  }

  function uniquifyIds(root, prefix) {
    root.querySelectorAll('[id]').forEach(function (el) {
      el.id = prefix + el.id;
    });
    root.querySelectorAll('a[href^="#"]').forEach(function (anchor) {
      var href = anchor.getAttribute('href');
      if (href && href.length > 1) {
        anchor.setAttribute('href', '#' + prefix + href.slice(1));
      }
    });
  }

  function fetchPage(pageUrl) {
    if (pageCache.has(pageUrl)) {
      return pageCache.get(pageUrl);
    }
    var request = fetch(pageUrl, { credentials: 'same-origin' }).then(function (response) {
      if (!response.ok) {
        throw new Error('HTTP ' + response.status);
      }
      return response.text();
    }).then(function (html) {
      var doc = new DOMParser().parseFromString(html, 'text/html');
      var article = doc.querySelector('article.markdown');
      if (!article) {
        throw new Error('No page content');
      }
      return { article: article, baseUrl: pageUrl };
    });
    pageCache.set(pageUrl, request);
    request.catch(function () {
      pageCache.delete(pageUrl);
    });
    return request;
  }

  function placePreview(link, panel) {
    var paragraph = link.closest('p');
    if (paragraph) {
      paragraph.after(panel);
      return;
    }
    var item = link.closest('li');
    if (item) {
      var nested = null;
      for (var i = 0; i < item.children.length; i++) {
        if (item.children[i].matches('ul, ol')) {
          nested = item.children[i];
          break;
        }
      }
      if (nested) {
        item.insertBefore(panel, nested);
      } else {
        item.appendChild(panel);
      }
      return;
    }
    var block = link.closest('h1, h2, h3, h4, h5, h6, blockquote, td, th, dd, dt, figcaption');
    if (block) {
      block.after(panel);
      return;
    }
    link.after(panel);
  }

  function closePreview(link) {
    var panel = link._refPreviewPanel;
    if (link._refPreviewAbort) {
      link._refPreviewAbort.aborted = true;
      link._refPreviewAbort = null;
    }
    if (panel && panel.parentNode) {
      panel.parentNode.removeChild(panel);
    }
    link._refPreviewPanel = null;
    link.setAttribute('aria-expanded', 'false');
    link.removeAttribute('aria-controls');
  }

  function openPreview(link) {
    var url = parseLink(link);
    if (!url) {
      return;
    }
    closePreview(link);

    var panelId = 'ref-preview-' + (++previewSeq);
    var panel = document.createElement('div');
    panel.className = 'ref-preview';
    panel.id = panelId;
    panel.setAttribute('role', 'region');
    panel.setAttribute('aria-label', link.textContent.trim() || 'Preview');

    var closeBtn = document.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'ref-preview-close';
    closeBtn.setAttribute('aria-label', 'Close');
    closeBtn.title = 'Close';
    closeBtn.textContent = '\u00d7';
    closeBtn.addEventListener('click', function (event) {
      event.preventDefault();
      event.stopPropagation();
      closePreview(link);
    });

    var body = document.createElement('div');
    body.className = 'ref-preview-body';
    body.textContent = 'Loading\u2026';

    panel.appendChild(closeBtn);
    panel.appendChild(body);
    placePreview(link, panel);

    link._refPreviewPanel = panel;
    link.setAttribute('aria-expanded', 'true');
    link.setAttribute('aria-controls', panelId);

    var token = { aborted: false };
    link._refPreviewAbort = token;

    var pageUrl = pageFetchUrl(url);
    var hash = decodeHash(url.hash);

    fetchPage(pageUrl).then(function (page) {
      if (token.aborted || link._refPreviewPanel !== panel) {
        return;
      }
      var html = extractContent(page.article, hash);
      if (html === null) {
        body.textContent = 'Could not find that section.';
        return;
      }
      body.innerHTML = html;
      absolutize(body, page.baseUrl);
      uniquifyIds(body, panelId + '-');
      prepareRefLinks(body);
      if (typeof window.cyberAddCopyButtons === 'function') {
        window.cyberAddCopyButtons(body);
      }
      if (typeof window.cyberApplyTarget === 'function') {
        window.cyberApplyTarget(body);
      }
    }).catch(function () {
      if (token.aborted || link._refPreviewPanel !== panel) {
        return;
      }
      body.textContent = 'Could not load that page.';
    });
  }

  function togglePreview(link) {
    if (link.getAttribute('aria-expanded') === 'true') {
      closePreview(link);
      return;
    }
    openPreview(link);
  }

  function bindRefLink(anchor) {
    if (anchor.dataset.refPreviewBound === '1') {
      return;
    }
    var url = parseLink(anchor);
    if (!url) {
      return;
    }
    anchor.dataset.refPreview = '1';
    anchor.dataset.refPreviewBound = '1';
    anchor.classList.add('ref-preview-link');
    anchor.setAttribute('href', cleanMarkedUrl(url));
    anchor.setAttribute('aria-expanded', 'false');
    anchor.addEventListener('click', function (event) {
      if (event.defaultPrevented || event.button !== 0) {
        return;
      }
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
        return;
      }
      event.preventDefault();
      togglePreview(anchor);
    });
  }

  function prepareRefLinks(root) {
    var scope = root || document;
    scope.querySelectorAll('a[href]').forEach(function (anchor) {
      if (anchor.dataset.refPreview === '1' || isMarkedRef(anchor)) {
        bindRefLink(anchor);
      }
    });
  }

  prepareRefLinks(document);
})();
