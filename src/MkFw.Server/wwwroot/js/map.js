/**
 * Blazor ↔ Cytoscape для /map (этап 5d).
 * Загрузка lib: cytoscape → layout-base → cose-base → cytoscape-fcose.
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
    return { 'line-color': color, 'target-arrow-color': color, 'line-style': 'dashed', 'width': 3 };
  }
  return { 'line-color': color, 'target-arrow-color': color, 'line-style': 'solid', 'width': 2 };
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
      internetMembers: n.internetMembers || [],
      monitorOnly: !!n.monitorOnly,
      nowUnavailable: !!n.nowUnavailable,
      ambiguousHosts: n.ambiguousHosts || []
    },
    classes: n.kind
  }));
  const edges = (graph.edges || []).map(e => ({
    data: {
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.label,
      direction: e.direction,
      connCount: e.connCount,
      closing: e.closing,
      stateNow: e.stateNow,
      stateWill: e.stateWill,
      ports: e.ports || []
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
}

function runLayout(hint) {
  if (!cy) return;
  const n = cy.nodes().filter(n => n.data('kind') !== 'group' || !n.isParent()).length;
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
    // Концентрическая раскладка на всю область контейнера (до ~40 узлов).
    cy.layout({
      name: 'concentric',
      animate: false,
      fit: true,
      padding: 40,
      avoidOverlap: true,
      spacingFactor: 1.25,
      concentric: ele => {
        const k = ele.data('kind');
        if (k === 'host' || k === 'group') return 10;
        if (k === 'subnet') return 5;
        return 1;
      },
      levelWidth: () => 1,
      minNodeSpacing: 36
    }).run();
  }
  fitView();
}

function fitView() {
  if (!cy) return;
  cy.resize();
  cy.fit(cy.elements(), 40);
}

function onWindowResize() {
  fitView();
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
  window.addEventListener('resize', onWindowResize);
  cy = cytoscape({
    container: el,
    elements: [],
    style: [
      { selector: 'node', style: {
        'label': 'data(label)',
        'color': '#f2f6fa',
        'text-outline-color': '#0a0f15',
        'text-outline-width': 3,
        'font-size': 13,
        'text-valign': 'bottom',
        'text-margin-y': 4,
        'background-color': '#3d5a73',
        'width': 46, 'height': 46
      }},
      { selector: 'node.host', style: {
        'background-color': '#4a7a9b', 'shape': 'ellipse', 'font-size': 13, 'font-weight': 'bold'
      }},
      { selector: 'node.service', style: {
        'background-color': '#4b5563', 'shape': 'hexagon', 'width': 50, 'height': 44, 'font-size': 12
      }},
      { selector: 'node.linklocal', style: {
        'background-color': '#3f6f6a', 'shape': 'round-tag', 'width': 52, 'height': 36, 'font-size': 12
      }},
      { selector: 'node.ambiguous', style: {
        'background-color': '#8a5a2b', 'shape': 'octagon', 'border-width': 2, 'border-style': 'dashed',
        'border-color': '#e0a030', 'width': 50, 'height': 50, 'font-size': 12
      }},
      { selector: 'node.group', style: {
        'background-color': '#d4a24a', 'shape': 'round-rectangle',
        'color': '#111', 'text-outline-width': 0, 'font-weight': 'bold', 'text-valign': 'center',
        'width': 70, 'height': 44
      }},
      { selector: 'node:parent', style: {
        'background-opacity': 0.12, 'border-width': 1, 'border-color': '#d4a24a',
        'label': 'data(label)', 'text-valign': 'top', 'color': '#d4a24a',
        'text-outline-width': 0
      }},
      { selector: 'node.subnet', style: { 'background-color': '#5a6a7a', 'shape': 'round-rectangle', 'width': 56, 'height': 32 } },
      { selector: 'node.internet', style: { 'background-color': '#6b4c9a', 'shape': 'diamond', 'width': 52, 'height': 52 } },
      { selector: 'edge', style: {
        'curve-style': 'bezier',
        'target-arrow-shape': 'triangle',
        'arrow-scale': 0.9,
        'label': 'data(label)',
        'font-size': 9,
        'color': '#e8eef4',
        'text-outline-color': '#0a0f15',
        'text-outline-width': 2,
        'text-background-color': '#0a0f15',
        'text-background-opacity': 0.65,
        'text-background-padding': 2
      }},
      { selector: 'edge:selected', style: { 'width': 4, 'line-color': '#d4a24a', 'target-arrow-color': '#d4a24a' } },
      { selector: 'node:selected', style: { 'border-width': 3, 'border-color': '#d4a24a' } }
    ],
    wheelSensitivity: 0.25,
    boxSelectionEnabled: true,
    selectionType: 'additive'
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

  cy.on('select unselect', () => {
    if (!dotNet) return;
    const edges = cy.edges(':selected').map(e => ({
      id: e.id(),
      ports: e.data('ports') || [],
      closing: e.data('closing'),
      label: e.data('label')
    }));
    dotNet.invokeMethodAsync('OnSelectionChanged', JSON.stringify(edges));
  });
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

export function dispose() {
  window.removeEventListener('resize', onWindowResize);
  if (cy) {
    cy.destroy();
    cy = null;
  }
  dotNet = null;
}
