/**
 * Blazor ↔ Cytoscape для /map (этап 5d).
 * Вид узлов/связей — как docs/design/map-demo-5d.html (одобрен владельцем).
 */
let cy = null;
let dotNet = null;
let viewMode = 'now';
let libsReady = false;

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

function stateColor(state, closing, mode) {
  if (mode === 'will' && closing) return '#e0a030';
  const s = mode === 'now' ? state.now : state.will;
  if (s === 'Allowed' || s === 1) return '#3fb67a';
  if (s === 'Denied' || s === 2) return '#e5534b';
  return '#b8c7d9';
}

function edgeLineStyle(closing, mode, state) {
  const color = stateColor(state, closing, mode);
  if (mode === 'will' && closing) {
    return {
      'line-color': color,
      'target-arrow-color': color,
      'line-style': 'dashed',
      'line-dash-pattern': [8, 4],
      'width': 5,
      'underlay-color': '#e0a030',
      'underlay-opacity': 0.25,
      'underlay-padding': 4
    };
  }
  const s = mode === 'now' ? state.now : state.will;
  const denied = s === 'Denied' || s === 2;
  return {
    'line-color': color,
    'target-arrow-color': color,
    'line-style': denied ? 'dashed' : 'solid',
    'width': denied ? 2.5 : 2,
    'underlay-opacity': 0
  };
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
      connCount: 0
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
      ports: e.ports || [],
      _hover: false
    },
    classes: e.closing ? 'closing' : ''
  }));
  return nodes.concat(edges);
}

function applyEdgeColors() {
  if (!cy) return;
  cy.edges().forEach(ed => {
    const d = ed.data();
    const st = edgeLineStyle(d.closing, viewMode, { now: d.stateNow, will: d.stateWill });
    ed.style(st);
  });
  updateEdgeLabels();
}

function updateEdgeLabels() {
  if (!cy) return;
  const many = cy.edges().length > 15;
  const zoom = cy.zoom();
  cy.edges().forEach(ed => {
    const d = ed.data();
    const show = !many || ed.selected() || d._hover || zoom >= 1.2;
    ed.style('label', show ? (d.label || '') : '');
  });
}

function runLayout(hint) {
  if (!cy) return;
  const n = cy.nodes().filter(nd => nd.data('kind') !== 'group' || !nd.isParent()).length;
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

function fitView() {
  if (!cy) return;
  cy.resize();
  cy.fit(cy.elements(), 40);
  updateEdgeLabels();
}

function onWindowResize() {
  fitView();
}

function onKeyDown(ev) {
  if (ev.key === 'Escape' && dotNet) {
    dotNet.invokeMethodAsync('OnEscape');
  }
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
  cy = cytoscape({
    container: el,
    elements: [],
    style: [
      { selector: 'node', style: {
        'label': 'data(label)',
        'text-wrap': 'wrap',
        'text-max-width': 90,
        'color': '#ffffff',
        'text-outline-color': '#0a0f15',
        'text-outline-width': 2,
        'font-size': 12,
        'font-weight': 'bold',
        'text-valign': 'bottom',
        'text-margin-y': 4,
        'background-color': '#2f6fb0',
        'border-width': 2,
        'border-color': '#8cc4ff',
        'shape': 'round-rectangle',
        'width': 30, 'height': 30
      }},
      { selector: 'node.host', style: {
        'background-color': '#2f6fb0',
        'border-color': '#8cc4ff',
        'shape': 'round-rectangle',
        'width': 30, 'height': 30,
        'font-size': 12, 'font-weight': 'bold', 'color': '#ffffff'
      }},
      { selector: 'node.host[os = "Windows"]', style: {
        'background-color': '#5560c8', 'border-color': '#b3b9ff'
      }},
      { selector: 'node.service', style: {
        'background-color': '#4b5563', 'border-color': '#9ca3af',
        'shape': 'hexagon', 'width': 28, 'height': 24, 'font-size': 10, 'color': '#c9d4e0'
      }},
      { selector: 'node.linklocal', style: {
        'background-color': '#4b5563', 'border-color': '#9ca3af',
        'shape': 'hexagon', 'width': 28, 'height': 24, 'font-size': 10, 'color': '#c9d4e0'
      }},
      { selector: 'node.ambiguous', style: {
        'background-color': '#8a5a2b', 'shape': 'octagon', 'border-width': 2, 'border-style': 'dashed',
        'border-color': '#e0a030', 'width': 36, 'height': 36, 'font-size': 11
      }},
      { selector: 'node.group', style: {
        'background-color': '#d4a24a', 'shape': 'round-rectangle',
        'color': '#111', 'text-outline-width': 0, 'font-weight': 'bold', 'text-valign': 'center',
        'width': 60, 'height': 40, 'border-width': 0
      }},
      { selector: 'node:parent', style: {
        'background-color': '#16212d', 'background-opacity': 0.6,
        'border-width': 1, 'border-color': '#3a4d63', 'border-style': 'dashed',
        'label': 'data(label)', 'text-valign': 'top', 'color': '#d4a24a',
        'text-outline-width': 0, 'padding': 16, 'shape': 'round-rectangle'
      }},
      { selector: 'node.subnet', style: {
        'background-color': '#7a5a9e', 'border-color': '#c9a8f0', 'border-width': 2,
        'shape': 'hexagon', 'width': 34, 'height': 30, 'font-size': 10, 'color': '#c9d4e0'
      }},
      { selector: 'node.internet', style: {
        'background-color': '#1d7f99', 'border-color': '#7fe0ff', 'border-width': 2,
        'shape': 'ellipse', 'width': 44, 'height': 44, 'font-size': 11, 'color': '#c9d4e0'
      }},
      { selector: 'edge', style: {
        'curve-style': 'bezier',
        'target-arrow-shape': 'triangle',
        'arrow-scale': 0.8,
        'width': 2,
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
      { selector: 'edge:selected', style: {
        'underlay-color': '#ffffff', 'underlay-opacity': 0.35, 'underlay-padding': 5
      }},
      { selector: 'node:selected', style: { 'border-color': '#ffffff', 'border-width': 3 } }
    ],
    wheelSensitivity: 0.25,
    boxSelectionEnabled: true,
    selectionType: 'single'
  });

  cy.on('tap', 'node', evt => {
    const n = evt.target;
    if (dotNet) {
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

  cy.on('select unselect', () => {
    if (!dotNet) return;
    updateEdgeLabels();
    const edges = cy.edges(':selected').map(e => ({
      id: e.id(),
      ports: e.data('ports') || [],
      closing: e.data('closing'),
      label: e.data('label')
    }));
    dotNet.invokeMethodAsync('OnSelectionChanged', JSON.stringify(edges));
  });

  cy.on('mouseover', 'edge', ev => {
    ev.target.data('_hover', true);
    updateEdgeLabels();
  });
  cy.on('mouseout', 'edge', ev => {
    ev.target.data('_hover', false);
    updateEdgeLabels();
  });
  cy.on('zoom', () => updateEdgeLabels());
}

export function setGraph(graphJson, mode) {
  if (!cy) return;
  const graph = typeof graphJson === 'string' ? JSON.parse(graphJson) : graphJson;
  viewMode = mode || 'now';
  cy.elements().remove();
  cy.add(toElements(graph));
  applyEdgeColors();
  runLayout(graph.layoutHint || 'concentric');
}

export function setViewMode(mode) {
  viewMode = mode || 'now';
  applyEdgeColors();
}

export function clearSelection() {
  if (cy) cy.elements().unselect();
}

export function fit() {
  fitView();
}

export function dispose() {
  window.removeEventListener('resize', onWindowResize);
  window.removeEventListener('keydown', onKeyDown);
  if (cy) {
    cy.destroy();
    cy = null;
  }
  dotNet = null;
}
