import { useEffect, useRef, useState } from "react";
import { Plus, X, Maximize2, Minimize2, RefreshCw } from "lucide-react";
import Card from "../../components/Card";
import TerminalSession from "../../components/TerminalSession";
import { api } from "../../api";

const SAVED_COMMANDS = [
  "show version", "show ip interface brief", "show running-config",
  "show ip route", "show mac address-table", "show interfaces",
];

const ADMIN_USER = "vish";
const ROLE = "config_admin";

const STATUS_COLOR = { connecting: "var(--text-muted)", connected: "var(--good)", error: "var(--bad)", closed: "var(--text-faint)" };
const STATUS_LABEL = { connecting: "Connecting…", connected: "Connected", error: "Disconnected", closed: "Closed" };

let nextTabId = 1;

export default function Cli() {
  const [devices, setDevices] = useState([]);
  const [selectedDevice, setSelectedDevice] = useState("");
  const [tabs, setTabs] = useState([]); // {id, device, status}
  const [activeTabId, setActiveTabId] = useState(null);
  const [quickCommands, setQuickCommands] = useState({});
  const [fullscreen, setFullscreen] = useState(false);
  const termRefs = useRef({}); // tabId -> TerminalSession ref
  const wrapperRef = useRef(null);

  useEffect(() => { api.listDevices().then(setDevices).catch(() => {}); }, []);

  const activeTab = tabs.find((t) => t.id === activeTabId);
  useEffect(() => {
    if (activeTab) api.getCliQuickCommands(activeTab.device.device_id).then(setQuickCommands).catch(() => setQuickCommands({}));
  }, [activeTab?.device.device_id]);

  const openTab = () => {
    const device = devices.find((d) => d.device_id === selectedDevice);
    if (!device) return;
    const id = nextTabId++;
    setTabs((prev) => [...prev, { id, device, status: "connecting" }]);
    setActiveTabId(id);
  };

  const closeTab = (id) => {
    setTabs((prev) => {
      const next = prev.filter((t) => t.id !== id);
      if (activeTabId === id) setActiveTabId(next.length ? next[next.length - 1].id : null);
      return next;
    });
    delete termRefs.current[id];
  };

  const setTabStatus = (id, status) => {
    setTabs((prev) => prev.map((t) => (t.id === id ? { ...t, status } : t)));
  };

  const sendToActive = (cmd) => {
    termRefs.current[activeTabId]?.sendCommand(cmd);
  };

  const toggleFullscreen = () => {
    if (!document.fullscreenElement) {
      wrapperRef.current?.requestFullscreen?.();
      setFullscreen(true);
    } else {
      document.exitFullscreen?.();
      setFullscreen(false);
    }
  };
  useEffect(() => {
    const onChange = () => setFullscreen(!!document.fullscreenElement);
    document.addEventListener("fullscreenchange", onChange);
    return () => document.removeEventListener("fullscreenchange", onChange);
  }, []);

  return (
    <div>
      <div className="page-head">
        <div><h1>CLI</h1><p>Full, audited terminal access to any onboarded device — real interactive SSH, one session per tab.</p></div>
      </div>

      <Card>
        <div className="grid-2col" style={{ marginBottom: 16 }}>
          <div>
            <label>Device</label>
            <select value={selectedDevice} onChange={(e) => setSelectedDevice(e.target.value)}>
              <option value="">Select a device…</option>
              {devices.map((d) => <option key={d.device_id} value={d.device_id}>{d.hostname} ({d.vendor})</option>)}
            </select>
          </div>
          <div style={{ display: "flex", alignItems: "flex-end" }}>
            <button className="btn-primary" onClick={openTab} disabled={!selectedDevice}>
              <Plus size={14} /> New Session
            </button>
          </div>
        </div>

        <div ref={wrapperRef} style={{ background: fullscreen ? "var(--surface)" : "transparent" }}>
          {tabs.length === 0 ? (
            <div className="empty-state" style={{ padding: "50px 20px" }}>
              <h3>No sessions open</h3>
              <p>Select a device above and click New Session — each session is its own real, persistent SSH connection.</p>
            </div>
          ) : (
            <div className="cli-layout">
              <div className="cli-panel">
                <div className="cli-panel-head">Saved Commands</div>
                {SAVED_COMMANDS.map((c) => (
                  <div key={c} className="cli-saved-cmd" onClick={() => sendToActive(c)}>{c}</div>
                ))}
                {(quickCommands.enter_config_mode || quickCommands.save_config) && (
                  <>
                    <div className="cli-panel-head" style={{ borderTop: "1px solid var(--border)" }}>Vendor Quick Actions</div>
                    {quickCommands.enter_config_mode && (
                      <div className="cli-saved-cmd" onClick={() => window.confirm(`Run "${quickCommands.enter_config_mode}"?`) && sendToActive(quickCommands.enter_config_mode)}>
                        {quickCommands.enter_config_mode}
                      </div>
                    )}
                    {quickCommands.save_config && (
                      <div className="cli-saved-cmd" onClick={() => window.confirm(`Run "${quickCommands.save_config}"?`) && sendToActive(quickCommands.save_config)}>
                        {quickCommands.save_config}
                      </div>
                    )}
                  </>
                )}
              </div>

              <div className="cli-panel" style={{ flex: 1, minWidth: 0 }}>
                <div style={{ display: "flex", alignItems: "center", borderBottom: "1px solid var(--border)" }}>
                  <div style={{ display: "flex", flex: 1, overflowX: "auto" }}>
                    {tabs.map((t) => (
                      <div
                        key={t.id}
                        onClick={() => setActiveTabId(t.id)}
                        style={{
                          display: "flex", alignItems: "center", gap: 8, padding: "8px 12px", cursor: "pointer",
                          borderBottom: t.id === activeTabId ? "2px solid var(--accent)" : "2px solid transparent",
                          background: t.id === activeTabId ? "var(--surface-2)" : "transparent", whiteSpace: "nowrap",
                        }}
                      >
                        <span style={{ width: 7, height: 7, borderRadius: "50%", background: STATUS_COLOR[t.status], flexShrink: 0 }} />
                        <span style={{ fontSize: 12.5 }}>{t.device.hostname}</span>
                        <X size={13} onClick={(e) => { e.stopPropagation(); closeTab(t.id); }} style={{ opacity: 0.6 }} />
                      </div>
                    ))}
                  </div>
                  <div style={{ display: "flex", gap: 4, padding: "0 8px" }}>
                    {activeTab?.status === "error" && (
                      <button className="btn-ghost" onClick={() => termRefs.current[activeTabId]?.reconnect()} title="Reconnect">
                        <RefreshCw size={14} />
                      </button>
                    )}
                    <button className="btn-ghost" onClick={toggleFullscreen} title="Fullscreen">
                      {fullscreen ? <Minimize2 size={14} /> : <Maximize2 size={14} />}
                    </button>
                  </div>
                </div>
                {activeTab && (
                  <div style={{ fontSize: 11, color: STATUS_COLOR[activeTab.status], padding: "4px 12px" }}>
                    {STATUS_LABEL[activeTab.status]}
                  </div>
                )}
                <div style={{ flex: 1, minHeight: fullscreen ? "calc(100vh - 140px)" : 420, background: "#0A0D12" }}>
                  {tabs.map((t) => (
                    <TerminalSession
                      key={t.id}
                      ref={(r) => { termRefs.current[t.id] = r; }}
                      device={t.device}
                      adminUser={ADMIN_USER}
                      role={ROLE}
                      active={t.id === activeTabId}
                      onStatusChange={(status) => setTabStatus(t.id, status)}
                    />
                  ))}
                </div>
              </div>

              <div className="cli-panel">
                <div className="cli-panel-head">AI Assistant</div>
                <div className="cli-output-panel">
                  Command explanations and suggested next steps will appear here once the assistant is wired in.
                </div>
              </div>
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}
