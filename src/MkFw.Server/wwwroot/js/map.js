/**
 * Blazor ↔ Cytoscape для /map (этап 5d).
 * Вид узлов/связей — как docs/design/map-demo-5d.html (одобрен владельцем).
 */
let cy = null;
let dotNet = null;
let viewMode = 'now';
let libsReady = false;
let labelThrottle = false;
let labelsZoomMode = false;
// Масштаб после подгонки: подписи при многих связях — только если пользователь приблизил в 1.5 раза.
let baseZoom = 1;
let resizeObs = null;

const EXTERNAL_KINDS = new Set(['subnet', 'internet', 'service', 'linklocal', 'ambiguous']);

function loadScript(src) {
  return new Promise((resolve, reject) => {
    if (document.querySelector(`script[data-mkfw-lib="${src}"]`)) {
      resolve();
      return;
    }
    const s = document.createElement('script');
    s.src = src;
    s.async = false;
    s.dataset.mkfwLib = src;
    s.onload = () => resolve();
    s.onerror = () => reject(new Error('Не загружен ' + src));
    document.head.appendChild(s);
  });
}

async function ensureLibs() {
  if (libsReady) return;
  await loadScript('/lib/cytoscape/cytoscape.min.js');
  await loadScript('/lib/layout-base/layout-base.js');
  await loadScript('/lib/cose-base/cose-base.js');
  await loadScript('/lib/cytoscape-fcose/cytoscape-fcose.js');
  if (typeof cytoscape !== 'undefined' && typeof cytoscapeFcose === 'function') {
    cytoscape.use(cytoscapeFcose);
  }
  libsReady = true;
}

function edgeStateClass(state, closing) {
  if (viewMode === 'will' && closing) return 'closing';
  const s = viewMode === 'now' ? state.now : state.will;
  if (s === 'Denied' || s === 2) return 'deny';
  if (s === 'Allowed' || s === 1) return 'ok';
  return 'none';
}

// Узлы — карточки (вариант «А», выбран владельцем 14.12.2026): значок слева, подпись внутри.
const ICON_SVG = {
  windows: c => `<rect x="2" y="2" width="9" height="9" fill="${c}"/><rect x="13" y="2" width="9" height="9" fill="${c}"/><rect x="2" y="13" width="9" height="9" fill="${c}"/><rect x="13" y="13" width="9" height="9" fill="${c}"/>`,
  server: c => `<rect x="3" y="3" width="18" height="7" rx="2" fill="none" stroke="${c}" stroke-width="2"/><rect x="3" y="14" width="18" height="7" rx="2" fill="none" stroke="${c}" stroke-width="2"/><circle cx="7" cy="6.5" r="1.3" fill="${c}"/><circle cx="7" cy="17.5" r="1.3" fill="${c}"/>`,
  stack: c => `<rect x="6" y="2" width="16" height="12" rx="2" fill="none" stroke="${c}" stroke-width="2"/><rect x="2" y="8" width="16" height="13" rx="2" fill="#2a2312" stroke="${c}" stroke-width="2"/>`,
  network: c => `<rect x="9" y="2" width="6" height="6" rx="1" fill="none" stroke="${c}" stroke-width="2"/><rect x="2" y="16" width="6" height="6" rx="1" fill="none" stroke="${c}" stroke-width="2"/><rect x="16" y="16" width="6" height="6" rx="1" fill="none" stroke="${c}" stroke-width="2"/><path d="M12 8v4M5 16v-4h14v4" fill="none" stroke="${c}" stroke-width="2"/>`,
  globe: c => `<circle cx="12" cy="12" r="9" fill="none" stroke="${c}" stroke-width="2"/><ellipse cx="12" cy="12" rx="4" ry="9" fill="none" stroke="${c}" stroke-width="2"/><path d="M3 12h18" stroke="${c}" stroke-width="2"/>`,
  question: c => `<circle cx="12" cy="12" r="9" fill="none" stroke="${c}" stroke-width="2"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .8-1 1.5V14" fill="none" stroke="${c}" stroke-width="2"/><circle cx="12" cy="17.5" r="1.2" fill="${c}"/>`
};
const iconCache = new Map();
function iconUri(name, color) {
  const key = name + color;
  if (!iconCache.has(key)) {
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">${ICON_SVG[name](color)}</svg>`;
    iconCache.set(key, 'data:image/svg+xml;utf8,' + encodeURIComponent(svg));
  }
  return iconCache.get(key);
}

function nodeIcon(n) {
  switch (n.kind) {
    case 'host': return n.osFamily === 'Windows' ? iconUri('windows', '#b3b9ff') : iconUri('server', '#8cc4ff');
    case 'group': return iconUri('stack', '#f3dca8');
    case 'internet': return iconUri('globe', '#7fe0ff');
    case 'ambiguous': return iconUri('question', '#f3dca8');
    case 'service': return iconUri('server', '#c9d4e0');
    default: return iconUri('network', n.kind === 'subnet' ? '#ddc8f5' : '#c9d4e0');
  }
}

// Подпись карточки — одна строка («адрес · N адр.»), очень длинная — по словам (~30 символов); размер — по тексту.
let measureCtx = null;
// Ширина текста как у Cytoscape (шрифт по умолчанию Helvetica Neue / Helvetica / sans-serif).
function textWidth(s, size) {
  if (!measureCtx) measureCtx = document.createElement('canvas').getContext('2d');
  measureCtx.font = size + 'px "Helvetica Neue", Helvetica, sans-serif';
  return measureCtx.measureText(s).width;
}

function cardBox(label, size) {
  const lines = [String(label || '').split(/\s*\n\s*/).filter(Boolean).join(' · ')].flatMap(part => {
    const out = []; let line = '';
    for (const w of part.split(/\s+/).filter(Boolean)) {
      if (line && (line + ' ' + w).length > 30) { out.push(line); line = w; } else { line = line ? line + ' ' + w : w; }
    }
    if (line) out.push(line);
    return out;
  });
  const ls = lines.length ? lines : [''];
  const widest = Math.max(...ls.map(l => textWidth(l, size)));
  return { text: ls.join('\n'), w: Math.max(56, Math.round(widest + 38)), h: ls.length * 14 + 14 };
}

function toElements(graph) {
  const nodes = (graph.nodes || []).map(n => ({
    data: {
      id: n.id,
      label: n.label,
      kind: n.kind,
      parent: n.parentId || undefined,
      hostId: n.hostId,
      groupId: n.groupId,
      os: n.osFamily,
      modeRu: n.modeRu,
      groupName: n.groupName,
      hostCount: n.hostCount,
      memberCount: n.memberCount || 0,
      internetMembers: n.internetMembers || [],
      monitorOnly: !!n.monitorOnly,
      nowUnavailable: !!n.nowUnavailable,
      ambiguousHosts: n.ambiguousHosts || [],
      connCount: 0,
      ...(() => { const b = cardBox(n.label, n.kind === 'host' || n.kind === 'group' ? 12 : 11); return { cardLabel: b.text, cardW: b.w, cardH: b.h }; })(),
      icon: nodeIcon(n)
    },
    classes: n.kind + (n.kind === 'group' && !n.parentId && (n.hostCount || 0) > 0 ? ' collapsed' : '')
  }));
  const edges = (graph.edges || []).map(e => ({
    data: {
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.label,
      direction: e.direction,
      connCount: e.connCount,
      cnt: e.connCount,
      closing: e.closing,
      stateNow: e.stateNow,
      stateWill: e.stateWill,
      ports: e.ports || []
    },
    classes: e.closing ? 'closing' : ''
  }));
  return nodes.concat(edges);
}

function applyEdgeStateClasses() {
  if (!cy) return;
  cy.edges().forEach(ed => {
    const d = ed.data();
    ed.removeClass('ok deny none closing');
    ed.addClass(edgeStateClass(d, d.closing));
  });
  refreshLabelThrottleMode();
}

function refreshLabelThrottleMode() {
  if (!cy) return;
  const many = cy.edges().length > 15;
  const zoom = cy.zoom();
  const wantZoomLabels = !many || zoom >= baseZoom * 1.5;
  if (many === labelThrottle && wantZoomLabels === labelsZoomMode) {
    return;
  }
  labelThrottle = many;
  labelsZoomMode = wantZoomLabels;
  cy.edges().removeClass('labels-throttled label-on');
  if (!labelThrottle) {
    return;
  }
  cy.edges().addClass('labels-throttled');
  if (labelsZoomMode) {
    cy.edges().addClass('label-on');
  } else {
    cy.edges(':selected').addClass('label-on');
  }
}

function setEdgeHover(edge, on) {
  if (!cy || !edge) return;
  if (labelThrottle && !labelsZoomMode) {
    if (on) edge.addClass('label-on');
    else if (!edge.selected()) edge.removeClass('label-on');
  }
}

function runLayout(hint) {
  if (!cy) return;
  const visible = cy.nodes().filter(nd => nd.data('kind') !== 'group' || !nd.isParent());
  const n = visible.length;
  const useFcose = hint === 'fcose' || n > 40;
  if (useFcose && cy.nodes('[kind = "group"]').length > 0) {
    cy.layout({
      name: 'fcose',
      animate: false,
      randomize: true,
      quality: 'default',
      nodeSeparation: 80,
      idealEdgeLength: 120
    }).run();
  } else if (hint === 'preset' || (!useFcose && n <= 40)) {
    const pos = computePresetPositions(cy);
    cy.layout({
      name: 'preset',
      animate: false,
      fit: false,
      padding: 40,
      positions: node => pos.get(node.id()) || { x: 0, y: 0 }
    }).run();
  } else {
    cy.layout({
      name: 'concentric',
      animate: false,
      fit: true,
      padding: 40,
      avoidOverlap: true,
      spacingFactor: 1.35,
      concentric: ele => {
        const k = ele.data('kind');
        if (k === 'host' || k === 'group') return 10;
        if (k === 'subnet') return 5;
        return 1;
      },
      levelWidth: () => 1,
      minNodeSpacing: 120
    }).run();
  }
  fitView();
}

// Порядок внешних узлов в левой колонке (как в образце: интернет сверху, подсети, служебные внизу).
const EXTERNAL_ORDER = { internet: 0, subnet: 1, ambiguous: 2, linklocal: 3, service: 4 };

// Позиции считаются один раз по id: collection.indexOf() в Cytoscape падает,
// если элемента нет в коллекции, — поэтому без indexOf.
function computePresetPositions(graph) {
  const pos = new Map();
  const STEP_Y = 96;

  const externals = graph.nodes()
    .filter(nd => EXTERNAL_KINDS.has(nd.data('kind')))
    .toArray()
    .sort((a, b) => (EXTERNAL_ORDER[a.data('kind')] ?? 9) - (EXTERNAL_ORDER[b.data('kind')] ?? 9)
      || String(a.data('label')).localeCompare(String(b.data('label'))));

  // Хосты (и свёрнутые группы) справа: по рамкам групп — колонка на группу; без группы — зигзаг.
  const columns = [];
  // Не длиннее 8 узлов в колонке — иначе при большом числе узлов карта не влезает по высоте.
  const MAX_COL = 8;
  const parents = graph.nodes().filter(nd => nd.isParent()).toArray();
  let groupCols = 0;
  parents.forEach(p => {
    const kids = p.children().filter(c => !c.isParent()).toArray();
    for (let i = 0; i < kids.length; i += MAX_COL) {
      columns.push(kids.slice(i, i + MAX_COL));
      groupCols++;
    }
  });
  const loose = graph.nodes()
    .filter(nd => !EXTERNAL_KINDS.has(nd.data('kind')) && !nd.isParent() && !nd.parent().nonempty())
    .toArray()
    .sort((a, b) => String(a.data('label')).localeCompare(String(b.data('label'))));

  const PER_COL = 6;
  for (let i = 0; i < loose.length; i += PER_COL) {
    columns.push(loose.slice(i, i + PER_COL));
  }

  // Внешние — колонками по MAX_COL справа налево от x = 0 (ближняя к хостам колонка — первая).
  const extCols = [];
  for (let i = 0; i < externals.length; i += MAX_COL) {
    extCols.push(externals.slice(i, i + MAX_COL));
  }

  const tallest = Math.max(...extCols.map(c => c.length), ...columns.map(c => c.length), 1);
  const midY = (tallest - 1) * STEP_Y / 2;

  extCols.forEach((col, ci) => {
    col.forEach((nd, i) => {
      pos.set(nd.id(), { x: -ci * 260, y: midY - (col.length - 1) * STEP_Y / 2 + i * STEP_Y });
    });
  });

  let x = 420;
  columns.forEach((col, ci) => {
    const zigzag = ci >= groupCols && col.length > 1;
    col.forEach((nd, i) => {
      pos.set(nd.id(), {
        x: x + (zigzag && i % 2 === 1 ? 230 : 0),
        y: midY - (col.length - 1) * STEP_Y / 2 + i * STEP_Y
      });
    });
    x += zigzag ? 500 : 280;
  });

  return pos;
}

function fitView() {
  if (!cy) return;
  cy.resize();
  const nodeCount = cy.nodes().filter(nd => nd.data('kind') !== 'group' || !nd.isParent()).length;
  cy.fit(cy.elements(), 40);
  // Не мельчить на широкой области, но только если граф при 0.85 целиком влезает по высоте;
  // в узкой (открыта панель) — граф должен поместиться целиком.
  const bb = cy.elements().boundingBox();
  const fitsAt085 = bb.h * 0.85 + 80 <= cy.height();
  if (nodeCount > 0 && nodeCount <= 40 && cy.zoom() < 0.85 && cy.width() >= 800 && fitsAt085) {
    cy.zoom(0.85);
    cy.center(cy.elements());
  }
  baseZoom = cy.zoom();
  refreshLabelThrottleMode();
}

function onWindowResize() {
  fitView();
}

function isModalOrInputFocused() {
  if (document.querySelector('.modal-backdrop')) return true;
  const ae = document.activeElement;
  if (!ae) return false;
  const tag = ae.tagName;
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || ae.isContentEditable;
}

function onKeyDown(ev) {
  if (ev.key === 'Escape' && dotNet && !isModalOrInputFocused()) {
    dotNet.invokeMethodAsync('OnEscape');
  }
}

function modifierSelect(evt) {
  return evt.originalEvent && (evt.originalEvent.ctrlKey || evt.originalEvent.metaKey);
}

export async function init(dotNetRef, containerId) {
  await ensureLibs();
  dotNet = dotNetRef;
  const el = document.getElementById(containerId);
  if (!el) throw new Error('Контейнер карты не найден');
  if (cy) {
    cy.destroy();
    cy = null;
  }
  window.removeEventListener('resize', onWindowResize);
  window.removeEventListener('keydown', onKeyDown);
  window.addEventListener('resize', onWindowResize);
  window.addEventListener('keydown', onKeyDown);
  // Панель справа сужает контейнер уже после рендера Blazor — подгонка по факту смены размера.
  if (resizeObs) resizeObs.disconnect();
  if (typeof ResizeObserver !== 'undefined') {
    let t = null;
    resizeObs = new ResizeObserver(() => {
      clearTimeout(t);
      t = setTimeout(() => fitView(), 60);
    });
    resizeObs.observe(el);
  }
  cy = cytoscape({
    container: el,
    elements: [],
    minZoom: 0.35,
    maxZoom: 2.5,
    style: [
      { selector: 'node', style: {
        'label': 'data(cardLabel)',
        'shape': 'round-rectangle',
        'width': 'data(cardW)', 'height': 'data(cardH)',
        'background-color': '#1c2a3a',
        'border-width': 1.5, 'border-color': '#2f8fd0',
        'background-image': 'data(icon)',
        'background-width': 14, 'background-height': 14,
        'background-position-x': 8, 'background-position-y': '50%',
        'background-clip': 'none', 'background-image-containment': 'over',
        'color': '#e8eef5', 'font-size': 12, 'font-weight': 'normal',
        'text-valign': 'center', 'text-halign': 'center',
        'text-margin-x': 9, 'text-justification': 'left',
        'text-wrap': 'wrap', 'text-max-width': 1000,
        'text-outline-width': 0
      }},
      { selector: 'node.host[os = "Windows"]', style: { 'border-color': '#5560c8' }},
      { selector: 'node.group', style: {
        'background-color': '#2a2312', 'border-color': '#d4a24a', 'border-style': 'dashed',
        'color': '#f3dca8'
      }},
      { selector: 'node.subnet', style: {
        'background-color': '#221a2e', 'border-color': '#7a5a9e', 'color': '#ddc8f5', 'font-size': 11
      }},
      { selector: 'node.internet', style: {
        'background-color': '#12303a', 'border-color': '#1d9fbf', 'color': '#bfefff', 'font-size': 11
      }},
      { selector: 'node.service, node.linklocal', style: {
        'background-color': '#1f242b', 'border-color': '#6b7280', 'color': '#c9d4e0', 'font-size': 11
      }},
      { selector: 'node.ambiguous', style: {
        'background-color': '#2e2012', 'border-color': '#e0a030', 'border-style': 'dashed',
        'color': '#f3dca8', 'font-size': 11
      }},
      { selector: 'node:parent', style: {
        'background-color': '#16212d', 'background-opacity': 0.6, 'background-image': 'none',
        'border-width': 1, 'border-color': '#3a4d63', 'border-style': 'dashed',
        'label': 'data(label)', 'text-valign': 'top', 'text-margin-x': 0, 'color': '#d4a24a',
        'font-weight': 'bold', 'padding': 16, 'shape': 'round-rectangle'
      }},
      { selector: 'edge', style: {
        'curve-style': 'bezier',
        'target-arrow-shape': 'triangle',
        'arrow-scale': 0.8,
        'width': 'mapData(cnt, 1, 20000, 1.5, 6)',
        'label': 'data(label)',
        'font-size': 10,
        'color': '#e6edf5',
        'text-background-color': '#0a0f15',
        'text-background-opacity': 0.92,
        'text-background-padding': 3,
        'text-background-shape': 'roundrectangle',
        'text-rotation': 'autorotate',
        'text-outline-width': 0
      }},
      { selector: 'edge.ok', style: {
        'line-color': '#3fb67a', 'target-arrow-color': '#3fb67a', 'line-style': 'solid'
      }},
      { selector: 'edge.deny', style: {
        'line-color': '#e5534b', 'target-arrow-color': '#e5534b', 'line-style': 'dashed', 'width': 2.5
      }},
      { selector: 'edge.none', style: {
        'line-color': '#b8c7d9', 'target-arrow-color': '#b8c7d9', 'line-style': 'solid', 'opacity': 0.85
      }},
      { selector: 'edge.closing', style: {
        'line-color': '#e0a030', 'target-arrow-color': '#e0a030',
        'width': 5, 'line-style': 'dashed', 'line-dash-pattern': [8, 4],
        'underlay-color': '#e0a030', 'underlay-opacity': 0.25, 'underlay-padding': 4
      }},
      { selector: 'edge.labels-throttled', style: { 'label': '' }},
      { selector: 'edge.labels-throttled.label-on', style: { 'label': 'data(label)' }},
      { selector: 'edge:selected', style: {
        'underlay-color': '#ffffff', 'underlay-opacity': 0.35, 'underlay-padding': 5
      }},
      { selector: 'node:selected', style: { 'border-color': '#ffffff', 'border-width': 3 } }
    ],
    wheelSensitivity: 7, // ~+21% за щелчок колёсика (замер в браузере; 1.1 давало ~+3%)
    boxSelectionEnabled: true,
    selectionType: 'additive'
  });

  cy.on('tap', 'node', evt => {
  if (dotNet) {
      const n = evt.target;
      dotNet.invokeMethodAsync('OnNodeClick', JSON.stringify({
        id: n.id(),
        kind: n.data('kind'),
        label: n.data('label'),
        hostId: n.data('hostId'),
        groupId: n.data('groupId'),
        os: n.data('os'),
        modeRu: n.data('modeRu'),
        groupName: n.data('groupName'),
        internetMembers: n.data('internetMembers') || [],
        monitorOnly: !!n.data('monitorOnly'),
        nowUnavailable: !!n.data('nowUnavailable'),
        ambiguousHosts: n.data('ambiguousHosts') || []
      }));
    }
  });

  cy.on('tap', 'edge', evt => {
    const e = evt.target;
    if (!modifierSelect(evt)) {
      cy.edges().unselect();
      e.unselect();
    }
    if (dotNet) {
      dotNet.invokeMethodAsync('OnEdgeClick', JSON.stringify({
        id: e.id(),
        source: e.data('source'),
        target: e.data('target'),
        label: e.data('label'),
        direction: e.data('direction'),
        closing: e.data('closing'),
        stateNow: e.data('stateNow'),
        stateWill: e.data('stateWill'),
        ports: e.data('ports') || []
      }));
    }
  });

  cy.on('tap', evt => {
    if (evt.target === cy && dotNet) {
      dotNet.invokeMethodAsync('OnBackgroundClick');
    }
  });

  cy.on('select unselect', 'edge', () => {
    if (!dotNet) return;
    refreshLabelThrottleMode();
    if (labelThrottle && !labelsZoomMode) {
      // Подпись — только у выделенных: снятые с выделения подписи не копятся.
      cy.edges(':unselected').removeClass('label-on');
      cy.edges(':selected').addClass('label-on');
    }
    const edges = cy.edges(':selected').map(e => ({
      id: e.id(),
      ports: e.data('ports') || [],
      closing: e.data('closing'),
      label: e.data('label')
    }));
    dotNet.invokeMethodAsync('OnSelectionChanged', JSON.stringify(edges));
  });

  cy.on('mouseover', 'edge', ev => setEdgeHover(ev.target, true));
  cy.on('mouseout', 'edge', ev => setEdgeHover(ev.target, false));
  cy.on('zoom', () => refreshLabelThrottleMode());
}

export function setGraph(graphJson, mode) {
  if (!cy) return;
  const graph = typeof graphJson === 'string' ? JSON.parse(graphJson) : graphJson;
  viewMode = mode || 'now';
  cy.elements().remove();
  cy.add(toElements(graph));
  // Новые связи без классов подписей — режим пересчитать заново.
  labelThrottle = null;
  labelsZoomMode = null;
  applyEdgeStateClasses();
  runLayout(graph.layoutHint || 'preset');
}

export function setViewMode(mode) {
  viewMode = mode || 'now';
  applyEdgeStateClasses();
}

export function clearSelection() {
  if (cy) cy.elements().unselect();
}

export function fit() {
  fitView();
}

// Подгонка вида — только при реальной смене размера (ResizeObserver), чтобы щелчок по узлу/связи
// при уже открытой панели не сбрасывал масштаб пользователя.
export function resize() {
  if (cy) {
    cy.resize();
  }
}

export function dispose() {
  if (resizeObs) {
    resizeObs.disconnect();
    resizeObs = null;
  }
  window.removeEventListener('resize', onWindowResize);
  window.removeEventListener('keydown', onKeyDown);
  if (cy) {
    cy.destroy();
    cy = null;
  }
  dotNet = null;
}