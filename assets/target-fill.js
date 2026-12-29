(function () {
  var STORAGE_KEY = 'book-target-value';
  var NEEDLE = '<TARGET>';
  var PLACEHOLDER = 'TARGET';
  var roots = [];
  var originals = new WeakMap();

  function collectTextNodes(root) {
    var nodes = [];
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode: function (node) {
        if (!node.nodeValue) {
          return NodeFilter.FILTER_REJECT;
        }
        var parent = node.parentElement;
        if (parent && parent.closest('.copy-code, .target-fill-panel')) {
          return NodeFilter.FILTER_REJECT;
        }
        return NodeFilter.FILTER_ACCEPT;
      }
    });
    var current = walker.nextNode();
    while (current) {
      nodes.push(current);
      current = walker.nextNode();
    }
    return nodes;
  }

  function snapshot(root) {
    if (originals.has(root)) {
      return;
    }
    originals.set(root, collectTextNodes(root).map(function (node) {
      return { node: node, value: node.nodeValue };
    }));
  }

  function restore(root) {
    var list = originals.get(root);
    if (!list) {
      return;
    }
    list.forEach(function (item) {
      if (item.node.nodeValue !== item.value) {
        item.node.nodeValue = item.value;
      }
    });
  }

  function fill(root, value) {
    snapshot(root);
    restore(root);
    if (!value) {
      return;
    }

    var nodes = collectTextNodes(root);
    var originalPieces = nodes.map(function (node) {
      return node.nodeValue;
    });
    var pieces = originalPieces.slice();
    var text = originalPieces.join('');
    var matches = [];
    var from = 0;
    while (from <= text.length - NEEDLE.length) {
      var idx = text.indexOf(NEEDLE, from);
      if (idx === -1) {
        break;
      }
      matches.push(idx);
      from = idx + NEEDLE.length;
    }

    var ranges = [];
    var offset = 0;
    originalPieces.forEach(function (piece, i) {
      ranges.push({ index: i, start: offset, end: offset + piece.length });
      offset += piece.length;
    });

    // Apply from the end against the original slices, writing into the working copy.
    // Later matches are handled first so earlier original offsets stay valid only
    // if each node is rebuilt from its original text. Rebuild after collecting edits.
    var edits = originalPieces.map(function () {
      return [];
    });
    matches.forEach(function (start) {
      var end = start + NEEDLE.length;
      var placed = false;
      ranges.forEach(function (range) {
        if (range.end <= start || range.start >= end) {
          return;
        }
        edits[range.index].push({
          start: Math.max(0, start - range.start),
          end: Math.min(originalPieces[range.index].length, end - range.start),
          text: placed ? '' : value
        });
        placed = true;
      });
    });

    edits.forEach(function (nodeEdits, i) {
      if (!nodeEdits.length) {
        return;
      }
      nodeEdits.sort(function (a, b) {
        return b.start - a.start;
      });
      var piece = originalPieces[i];
      nodeEdits.forEach(function (edit) {
        piece = piece.slice(0, edit.start) + edit.text + piece.slice(edit.end);
      });
      pieces[i] = piece;
    });

    nodes.forEach(function (node, i) {
      if (node.nodeValue !== pieces[i]) {
        node.nodeValue = pieces[i];
      }
    });
  }

  function remember(root) {
    if (roots.indexOf(root) === -1) {
      roots.push(root);
    }
  }

  function currentValue() {
    var input = document.querySelector('.target-fill-input');
    return input ? input.value.trim() : '';
  }

  function applyAll(value) {
    roots = roots.filter(function (root) {
      return root.isConnected;
    });
    roots.forEach(function (root) {
      fill(root, value);
    });
  }

  window.cyberApplyTarget = function (root) {
    if (!root) {
      return;
    }
    remember(root);
    fill(root, currentValue());
  };

  var article = document.querySelector('article.markdown');
  if (article) {
    remember(article);
  }

  var panel = document.createElement('form');
  panel.className = 'target-fill-panel';
  panel.setAttribute('autocomplete', 'off');

  var field = document.createElement('div');
  field.className = 'target-fill-field';

  var input = document.createElement('input');
  input.id = 'target-fill-input';
  input.className = 'target-fill-input';
  input.type = 'text';
  input.spellcheck = false;
  input.placeholder = PLACEHOLDER;
  input.setAttribute('aria-label', PLACEHOLDER);

  var clearBtn = document.createElement('button');
  clearBtn.type = 'button';
  clearBtn.className = 'target-fill-clear';
  clearBtn.textContent = '\u00d7';
  clearBtn.setAttribute('aria-label', 'Clear target and restore <TARGET>');
  clearBtn.title = 'Clear target';

  try {
    input.value = localStorage.getItem(STORAGE_KEY) || '';
  } catch (e) {}

  function syncClearButton() {
    var hasValue = input.value.trim() !== '';
    clearBtn.hidden = !hasValue;
    field.classList.toggle('has-value', hasValue);
  }

  function sync() {
    var value = input.value.trim();
    try {
      if (value) {
        localStorage.setItem(STORAGE_KEY, value);
      } else {
        localStorage.removeItem(STORAGE_KEY);
      }
    } catch (e) {}
    syncClearButton();
    applyAll(value);
  }

  input.addEventListener('input', sync);
  clearBtn.addEventListener('click', function () {
    input.value = '';
    sync();
    input.focus();
  });
  panel.addEventListener('submit', function (event) {
    event.preventDefault();
    sync();
  });

  function matchClearChecklistSize() {
    var clearBtnEl = document.querySelector('.clear-checklist');
    var probe = null;
    if (!clearBtnEl) {
      probe = document.createElement('button');
      probe.type = 'button';
      probe.className = 'target-size-probe';
      probe.textContent = 'CLEAR Checklists';
      probe.setAttribute('aria-hidden', 'true');
      probe.tabIndex = -1;
      probe.style.visibility = 'hidden';
      probe.style.pointerEvents = 'none';
      document.body.appendChild(probe);
      clearBtnEl = probe;
    }
    var rect = clearBtnEl.getBoundingClientRect();
    panel.style.width = rect.width + 'px';
    input.style.height = rect.height + 'px';
    if (probe) {
      probe.remove();
    }
  }

  field.appendChild(input);
  field.appendChild(clearBtn);
  panel.appendChild(field);
  document.body.appendChild(panel);
  matchClearChecklistSize();
  window.addEventListener('resize', matchClearChecklistSize);
  syncClearButton();
  applyAll(input.value.trim());
})();
