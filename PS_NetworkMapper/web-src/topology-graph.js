// Pure device-classification/edge extraction shared by graph.js (diagram) and map.js
// (geo view), so both views classify devices identically. No DOM, no vis-network, no map engine.

// One function scope, so this file's top-level helpers (asList, stripUnit, ...) stay private
// instead of becoming browser globals that same-named helpers in other scripts overwrite.
(function () {
// Local copy of utils.js's window.asArray - this file also runs under Node, where window is absent.
function asArray(val) {
  if (Array.isArray(val)) return val.filter(function (item) { return item !== null && item !== undefined; });
  if (val === null || val === undefined) return [];
  return [val];
}

function computeDeviceClassification(topology) {
  var result = new Map();

  // Two passes so a scanned device always wins over a neighbor placeholder for the same IP.
  topology.forEach(function (device) {
    if (!device || !device.DeviceIP) return;
    var isStack = !!(device.StackMembers && device.StackMembers.length > 1);
    result.set(String(device.DeviceIP), {
      scanned: true, isStack: isStack, hostname: device.Hostname || 'Unknown',
    });
  });

  topology.forEach(function (device) {
    if (!device || !device.DeviceIP || !device.Neighbors) return;
    asArray(device.Neighbors).forEach(function (neighbor) {
      var neighborIp = String(neighbor.ManagementIP);
      if (!neighborIp || neighborIp === 'Unknown' || neighborIp === '0.0.0.0') return;
      if (!result.has(neighborIp)) {
        result.set(neighborIp, { scanned: false, isStack: false, hostname: neighbor.Hostname || 'Unknown' });
      }
    });
  });

  return result;
}

// Per-device VLAN tags from the MAC table. No TrueClients gives an empty array, not a missing entry.
function computeVlanCache(topology) {
  var result = new Map();
  topology.forEach(function (device) {
    if (!device || !device.DeviceIP) return;
    result.set(String(device.DeviceIP), device.TrueClients ? asArray(device.TrueClients).map(function (c) { return String(c.VLAN_Tag); }) : []);
  });
  return result;
}

function computeNeighborEdges(topology) {
  var edges = [];
  var seen = new Set();

  topology.forEach(function (device) {
    if (!device || !device.DeviceIP || !device.Neighbors) return;
    var switchIp = String(device.DeviceIP);
    asArray(device.Neighbors).forEach(function (neighbor) {
      var neighborIp = String(neighbor.ManagementIP);
      if (!neighborIp || neighborIp === 'Unknown' || neighborIp === '0.0.0.0') return;
      var edgeKey = [switchIp, neighborIp].sort().join('-');
      if (seen.has(edgeKey)) return;
      seen.add(edgeKey);
      edges.push({ from: switchIp, to: neighborIp });
    });
  });

  return edges;
}

// Topology -> per-node display metadata keyed by IP. Kept out of buildSwitchMap so the rules have one
// implementation shared by the real caller and its test. `label` is the short hostname (no domain);
// the full name, IP, member count and model ride along for the card's second line and its tooltip.
// shape is 'custom': graph.js draws every device as a card (topology-style.js drawNodeCard).
function shortLabel(hostname, ip) {
  var h = hostname === null || hostname === undefined ? '' : String(hostname).trim();
  if (!h || h === 'Unknown') return String(ip);
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) && h.indexOf(':') === -1 && h.indexOf('.') > 0) h = h.slice(0, h.indexOf('.'));
  // Cut in the middle: the site prefix and the unit number at the end are what tell switches apart.
  return h.length > 22 ? h.slice(0, 15) + '\u2026' + h.slice(h.length - 6) : h;
}

function deviceModel(device) {
  var members = asArray(device && device.StackMembers);
  for (var i = 0; i < members.length; i++) {
    if (members[i] && members[i].Model && members[i].Model !== 'Unknown') return String(members[i].Model);
  }
  return null;
}

function buildSwitchMapNodeMeta(topology) {
  var allNodeMeta = new Map();
  var classification = computeDeviceClassification(topology);
  var deviceByIpLocal = new Map(topology.filter(function (d) { return d && d.DeviceIP; }).map(function (d) { return [String(d.DeviceIP), d]; }));
  var vlanCacheByIp = computeVlanCache(topology);

  // What the reporting switches said about each unscanned neighbour: its LLDP description, and whether
  // every report marked it unreachable.
  var heard = new Map();
  topology.forEach(function (device) {
    if (!device || !device.DeviceIP) return;
    asArray(device.Neighbors).forEach(function (n) {
      var ip = String(n.ManagementIP);
      if (deviceByIpLocal.has(ip)) return;
      var h = heard.get(ip) || { description: null, reachable: null };
      if (!h.description && n.Description) h.description = String(n.Description);
      if (n.Reachable === false && h.reachable !== true) h.reachable = false;
      else if (n.Reachable === true) h.reachable = true;
      heard.set(ip, h);
    });
  });

  classification.forEach(function (meta, ip) {
    var device = deviceByIpLocal.get(ip);
    var h = heard.get(ip) || {};
    allNodeMeta.set(ip, {
      label: shortLabel(meta.hostname, ip), shape: 'custom', isStack: meta.isStack, scanned: meta.scanned,
      vlanCache: vlanCacheByIp.get(ip) || [],
      ip: ip, hostname: meta.hostname,
      memberCount: meta.isStack ? device.StackMembers.length : 1,
      model: meta.scanned ? deviceModel(device) : null,
      scanStatus: meta.scanned ? (device.ScanStatus || null) : null,
      description: meta.scanned ? null : (h.description || null),
      reachable: meta.scanned ? true : (h.reachable === undefined ? null : h.reachable),
    });
  });

  return allNodeMeta;
}

// Dual-mode export: node:test (CJS/ESM interop) vs. browser <script> (no `module`).
if (typeof module !== 'undefined' && module.exports) {
    module.exports = { computeDeviceClassification: computeDeviceClassification, computeNeighborEdges: computeNeighborEdges, computeVlanCache: computeVlanCache, buildSwitchMapNodeMeta: buildSwitchMapNodeMeta, shortLabel: shortLabel };
} else if (typeof window !== 'undefined') {
    window.TopologyGraph = { computeDeviceClassification: computeDeviceClassification, computeNeighborEdges: computeNeighborEdges, computeVlanCache: computeVlanCache, buildSwitchMapNodeMeta: buildSwitchMapNodeMeta, shortLabel: shortLabel };
}
})();
