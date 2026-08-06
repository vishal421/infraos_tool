import { useEffect, useRef, useState } from "react";
import { Wifi, Network, Router, Share2, ShieldCheck, Globe, Server, Box, Trash2, Link2 } from "lucide-react";
import Card from "../components/Card";
import { api } from "../api";

const ICONS = {
  access_point: Wifi,
  l2_switch: Network,
  l3_switch: Share2,
  router: Router,
  firewall: ShieldCheck,
  isp: Globe,
  server: Server,
  other: Box,
};

const NODE_W = 96, NODE_H = 64;

export default function NetworkDiagram() {
  const [nodeTypes, setNodeTypes] = useState([]);
  const [devices, setDevices] = useState([]);
  const [nodes, setNodes] = useState([]);
  const [edges, setEdges] = useState([]);
  const [selectedNode, setSelectedNode] = useState(null);
  const [connectFrom, setConnectFrom] = useState(null);
  const [connecting, setConnecting] = useState(false);
  const [interfacesByDevice, setInterfacesByDevice] = useState({});
  const [loadError, setLoadError] = useState(null);
  const dragRef = useRef(null); // { nodeId, offsetX, offsetY }
  const svgRef = useRef(null);

  // Never let a malformed API response (wrong content-type, unexpected
  // shape) put a non-array into state that later gets .map()'d --
  // fall back to an empty list and surface the problem instead of
  // crashing the whole page.
  const asArray = (value, label) => {
    if (Array.isArray(value)) return value;
    setLoadError(`Expected a list from ${label} but got something else -- check the browser Network tab for that request.`);
    return [];
  };

  const load = () => {
    api.getNetworkDiagram()
      .then((g) => { setNodes(asArray(g?.nodes, "the diagram")); setEdges(asArray(g?.edges, "the diagram")); })
      .catch((err) => setLoadError(err.message));
  };

  useEffect(() => {
    api.getDiagramNodeTypes().then((r) => setNodeTypes(asArray(r, "node types"))).catch((err) => setLoadError(err.message));
    api.listDevices().then((r) => setDevices(asArray(r, "devices"))).catch((err) => setLoadError(err.message));
    load();
  }, []);

  const addNode = async (nodeType) => {
    const created = await api.createDiagramNode({ node_type: nodeType, label: nodeType.replace("_", " "), pos_x: 60, pos_y: 60 });
    setNodes((prev) => [...prev, created]);
  };

  const svgPoint = (evt) => {
    const rect = svgRef.current.getBoundingClientRect();
    return { x: evt.clientX - rect.left, y: evt.clientY - rect.top };
  };

  const onNodeMouseDown = (node, evt) => {
    evt.stopPropagation();
    const p = svgPoint(evt);
    dragRef.current = { nodeId: node.node_id, offsetX: p.x - node.pos_x, offsetY: p.y - node.pos_y, moved: false };
  };

  const onMouseMove = (evt) => {
    if (!dragRef.current) return;
    const p = svgPoint(evt);
    const { nodeId, offsetX, offsetY } = dragRef.current;
    dragRef.current.moved = true;
    setNodes((prev) => prev.map((n) => n.node_id === nodeId ? { ...n, pos_x: p.x - offsetX, pos_y: p.y - offsetY } : n));
  };

  const onMouseUp = () => {
    if (!dragRef.current) return;
    const { nodeId, moved } = dragRef.current;
    dragRef.current = null;
    if (!moved) return;
    const node = nodes.find((n) => n.node_id === nodeId);
    if (node) api.updateDiagramNode(nodeId, { pos_x: node.pos_x, pos_y: node.pos_y });
  };

  const onNodeClick = (node) => {
    if (dragRef.current?.moved) return; // was a drag, not a click
    if (connecting) {
      if (!connectFrom) {
        setConnectFrom(node.node_id);
      } else if (connectFrom !== node.node_id) {
        api.createDiagramEdge({ node_a: connectFrom, node_b: node.node_id }).then((e) => setEdges((prev) => [...prev, e]));
        setConnectFrom(null);
      }
      return;
    }
    setSelectedNode(node);
    if (node.device_id && !interfacesByDevice[node.device_id]) {
      api.getDeviceInterfaces(node.device_id).then((ifs) =>
        setInterfacesByDevice((prev) => ({ ...prev, [node.device_id]: ifs }))
      ).catch(() => {});
    }
  };

  const saveNodeEdit = async (patch) => {
    const updated = await api.updateDiagramNode(selectedNode.node_id, patch);
    setNodes((prev) => prev.map((n) => n.node_id === updated.node_id ? updated : n));
    setSelectedNode(updated);
    if (updated.device_id && !interfacesByDevice[updated.device_id]) {
      api.getDeviceInterfaces(updated.device_id).then((ifs) =>
        setInterfacesByDevice((prev) => ({ ...prev, [updated.device_id]: ifs }))
      ).catch(() => {});
    }
  };

  const removeNode = async (nodeId) => {
    await api.deleteDiagramNode(nodeId);
    setNodes((prev) => prev.filter((n) => n.node_id !== nodeId));
    setEdges((prev) => prev.filter((e) => e.node_a !== nodeId && e.node_b !== nodeId));
    setSelectedNode(null);
  };

  const removeEdge = async (edgeId) => {
    await api.deleteDiagramEdge(edgeId);
    setEdges((prev) => prev.filter((e) => e.edge_id !== edgeId));
  };

  const setEdgeInterface = async (edge, side, ifName) => {
    // No PATCH endpoint for edges -- delete and recreate with the new interface.
    await api.deleteDiagramEdge(edge.edge_id);
    const created = await api.createDiagramEdge({
      node_a: edge.node_a, node_b: edge.node_b,
      interface_a: side === "a" ? ifName : edge.interface_a,
      interface_b: side === "b" ? ifName : edge.interface_b,
    });
    setEdges((prev) => [...prev.filter((e) => e.edge_id !== edge.edge_id), created]);
  };

  const nodeById = (id) => nodes.find((n) => n.node_id === id);
  const deviceName = (id) => devices.find((d) => d.device_id === id)?.hostname;

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Network Diagram</h1>
          <p>Draw your real topology — WiFi, switches, routers, firewalls, ISP — and map each icon to an onboarded device and interface.</p>
        </div>
        <button className={connecting ? "btn-primary" : "btn-ghost"} onClick={() => { setConnecting(!connecting); setConnectFrom(null); }}>
          <Link2 size={14} /> {connecting ? "Click two icons to connect…" : "Connect"}
        </button>
      </div>

      {loadError && (
        <div style={{ color: "var(--bad)", fontSize: 13, margin: "0 0 14px", padding: "10px 14px", background: "var(--surface-2)", borderRadius: 8 }}>
          {loadError}
        </div>
      )}

      <Card>
        <div style={{ display: "flex", gap: 8, marginBottom: 14, flexWrap: "wrap" }}>
          {nodeTypes.map((t) => {
            const Icon = ICONS[t.type] || Box;
            return (
              <button key={t.type} className="btn-ghost" onClick={() => addNode(t.type)}>
                <Icon size={14} /> {t.label}
              </button>
            );
          })}
        </div>

        <div style={{ display: "flex", gap: 16 }}>
          <svg
            ref={svgRef}
            width="100%" height="520" viewBox="0 0 900 520"
            style={{ background: "var(--surface-2)", border: "1px solid var(--border)", borderRadius: 8, flex: 1 }}
            onMouseMove={onMouseMove}
            onMouseUp={onMouseUp}
            onMouseLeave={onMouseUp}
          >
            {edges.map((e) => {
              const a = nodeById(e.node_a), b = nodeById(e.node_b);
              if (!a || !b) return null;
              const x1 = a.pos_x + NODE_W / 2, y1 = a.pos_y + NODE_H / 2;
              const x2 = b.pos_x + NODE_W / 2, y2 = b.pos_y + NODE_H / 2;
              return (
                <g key={e.edge_id} style={{ cursor: "pointer" }} onClick={() => removeEdge(e.edge_id)}>
                  <line x1={x1} y1={y1} x2={x2} y2={y2} stroke="var(--text-faint)" strokeWidth="1.5" />
                  <circle cx={(x1 + x2) / 2} cy={(y1 + y2) / 2} r="7" fill="var(--surface-2)" stroke="var(--border)" />
                </g>
              );
            })}
            {nodes.map((n) => {
              const Icon = ICONS[n.node_type] || Box;
              const isSelected = selectedNode?.node_id === n.node_id;
              const isConnectSource = connectFrom === n.node_id;
              return (
                <g key={n.node_id} transform={`translate(${n.pos_x},${n.pos_y})`}
                   style={{ cursor: connecting ? "crosshair" : "grab" }}
                   onMouseDown={(evt) => onNodeMouseDown(n, evt)}
                   onClick={() => onNodeClick(n)}>
                  <rect width={NODE_W} height={NODE_H} rx="8"
                        fill="var(--surface)" stroke={isSelected || isConnectSource ? "var(--accent)" : "var(--border)"}
                        strokeWidth={isSelected || isConnectSource ? 2 : 1} />
                  <foreignObject x="8" y="8" width="20" height="20">
                    <Icon size={18} color="var(--text-muted)" />
                  </foreignObject>
                  <text x={NODE_W / 2} y={NODE_H - 10} textAnchor="middle" fontSize="11" fill="var(--text)">
                    {n.label.length > 14 ? n.label.slice(0, 13) + "…" : n.label}
                  </text>
                  {n.device_id && <circle cx={NODE_W - 10} cy="10" r="4" fill="var(--good)" />}
                </g>
              );
            })}
          </svg>

          <div style={{ width: 260, flexShrink: 0 }}>
            {!selectedNode ? (
              <div className="empty-state" style={{ padding: "20px 0" }}>
                <p>Click an icon on the canvas to rename it, map it to an onboarded device, or delete it. Click "Connect" then two icons to draw a link. Click a link to remove it.</p>
              </div>
            ) : (
              <div>
                <div className="filter-field" style={{ marginBottom: 10 }}>
                  <label>Label</label>
                  <input value={selectedNode.label} onChange={(e) => setSelectedNode({ ...selectedNode, label: e.target.value })}
                         onBlur={(e) => saveNodeEdit({ label: e.target.value })} />
                </div>
                <div className="filter-field" style={{ marginBottom: 10 }}>
                  <label>Mapped Device</label>
                  <select value={selectedNode.device_id || ""} onChange={(e) => saveNodeEdit({ device_id: e.target.value || null })}>
                    <option value="">— Unmanaged / external —</option>
                    {devices.map((d) => <option key={d.device_id} value={d.device_id}>{d.hostname}</option>)}
                  </select>
                </div>
                {selectedNode.device_id && (
                  <div style={{ fontSize: 12, color: "var(--text-muted)", marginBottom: 10 }}>
                    Mapped to {deviceName(selectedNode.device_id)} — its interfaces are now selectable on any link connected to this icon below.
                  </div>
                )}
                <button className="btn-ghost" onClick={() => removeNode(selectedNode.node_id)} style={{ color: "var(--bad)" }}>
                  <Trash2 size={14} /> Delete Icon
                </button>

                <div style={{ height: 16 }} />
                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--text-muted)", textTransform: "uppercase", marginBottom: 8 }}>Links</div>
                {edges.filter((e) => e.node_a === selectedNode.node_id || e.node_b === selectedNode.node_id).map((e) => {
                  const other = nodeById(e.node_a === selectedNode.node_id ? e.node_b : e.node_a);
                  const mySide = e.node_a === selectedNode.node_id ? "a" : "b";
                  const myIf = mySide === "a" ? e.interface_a : e.interface_b;
                  const options = selectedNode.device_id ? (interfacesByDevice[selectedNode.device_id] || []) : [];
                  return (
                    <div key={e.edge_id} style={{ fontSize: 12.5, padding: "8px 0", borderTop: "1px solid var(--border)" }}>
                      <div>↔ {other?.label || "?"}</div>
                      {selectedNode.device_id ? (
                        <select value={myIf || ""} onChange={(ev) => setEdgeInterface(e, mySide, ev.target.value || null)} style={{ marginTop: 4, width: "100%" }}>
                          <option value="">Select interface…</option>
                          {options.map((i) => <option key={i.if_name} value={i.if_name}>{i.if_name}</option>)}
                        </select>
                      ) : (
                        <div style={{ color: "var(--text-faint)", marginTop: 2 }}>No interface (unmanaged icon)</div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </Card>
    </div>
  );
}
