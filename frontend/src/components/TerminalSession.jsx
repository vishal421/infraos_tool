import { useEffect, useRef, useState, useImperativeHandle, forwardRef } from "react";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { WebLinksAddon } from "@xterm/addon-web-links";
import "@xterm/xterm/css/xterm.css";
import { api } from "../api";

// Matches the JSON message protocol in backend/app/api/cli.py:
//   client -> server: {type: "input"|"resize"|"ping", ...}
//   server -> client: {type: "ready"|"output"|"error"|"closed"|"pong", ...}

const RECONNECT_DELAY_MS = 2000;

const TerminalSession = forwardRef(function TerminalSession({ device, adminUser, role, active, onStatusChange }, ref) {
  const containerRef = useRef(null);
  const xtermRef = useRef(null);
  const fitAddonRef = useRef(null);
  const wsRef = useRef(null);
  const hadConnectedRef = useRef(false);
  const userClosedRef = useRef(false);
  const [status, setStatus] = useState("connecting"); // connecting | connected | error | closed

  const updateStatus = (next) => {
    setStatus(next);
    onStatusChange?.(next);
  };

  const openSocket = () => {
    const term = xtermRef.current;
    const cols = term?.cols || 80;
    const rows = term?.rows || 24;
    const ws = new WebSocket(
      `${api.wsBase}/cli/ws/${device.device_id}?admin_user=${encodeURIComponent(adminUser)}&role=${encodeURIComponent(role)}&cols=${cols}&rows=${rows}`
    );
    wsRef.current = ws;

    ws.onmessage = (evt) => {
      const msg = JSON.parse(evt.data);
      if (msg.type === "ready") {
        hadConnectedRef.current = true;
        updateStatus("connected");
        term.writeln(`\x1b[90m-- connected to ${msg.hostname}${msg.readonly ? " (read-only session)" : ""} --\x1b[0m`);
        term.focus();
      } else if (msg.type === "output") {
        term.write(msg.data);
      } else if (msg.type === "error") {
        term.writeln(`\r\n\x1b[31m[error] ${msg.message}\x1b[0m`);
      } else if (msg.type === "pong") {
        // heartbeat ack, nothing to render
      }
    };

    ws.onclose = (evt) => {
      if (userClosedRef.current) {
        updateStatus("closed");
        return;
      }
      updateStatus("error");
      term.writeln(`\r\n\x1b[31m-- connection closed (${evt.code}) --\x1b[0m`);
      // Auto-reconnect only for a session that had genuinely connected
      // before and then dropped -- retrying forever against bad
      // credentials or an unreachable device would just spam the
      // terminal, so a fresh failed attempt gets a manual Reconnect
      // action instead (surfaced by the parent via status).
      if (hadConnectedRef.current) {
        hadConnectedRef.current = false;
        setTimeout(() => { if (!userClosedRef.current) { updateStatus("connecting"); openSocket(); } }, RECONNECT_DELAY_MS);
      }
    };

    ws.onerror = () => { /* onclose fires right after with the real reason */ };
  };

  useEffect(() => {
    const term = new Terminal({
      convertEol: true,
      cursorBlink: true,
      fontSize: 13,
      fontFamily: "var(--font-mono, 'SF Mono', Menlo, monospace)",
      theme: {
        background: "#0A0D12",
        foreground: "#B8C4D0",
        cursor: "#B8C4D0",
        selectionBackground: "#2A3542",
      },
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);
    term.loadAddon(new WebLinksAddon());
    term.open(containerRef.current);
    fitAddon.fit();
    xtermRef.current = term;
    fitAddonRef.current = fitAddon;

    term.onData((data) => {
      if (wsRef.current?.readyState === WebSocket.OPEN) {
        wsRef.current.send(JSON.stringify({ type: "input", data }));
      }
    });
    term.onResize(({ cols, rows }) => {
      if (wsRef.current?.readyState === WebSocket.OPEN) {
        wsRef.current.send(JSON.stringify({ type: "resize", cols, rows }));
      }
    });

    const resizeObserver = new ResizeObserver(() => {
      try { fitAddon.fit(); } catch { /* container not visible yet */ }
    });
    resizeObserver.observe(containerRef.current);

    openSocket();

    return () => {
      userClosedRef.current = true;
      resizeObserver.disconnect();
      wsRef.current?.close(1000);
      term.dispose();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Re-fit whenever this tab becomes the active/visible one -- a
  // hidden (display:none) terminal can't measure its own size.
  useEffect(() => {
    if (active) setTimeout(() => { try { fitAddonRef.current?.fit(); } catch { /* noop */ } }, 0);
  }, [active]);

  useImperativeHandle(ref, () => ({
    reconnect: () => {
      hadConnectedRef.current = false;
      userClosedRef.current = false;
      updateStatus("connecting");
      xtermRef.current?.reset();
      openSocket();
    },
    sendCommand: (cmd) => {
      if (wsRef.current?.readyState === WebSocket.OPEN) {
        wsRef.current.send(JSON.stringify({ type: "input", data: cmd + "\r" }));
      }
    },
  }));

  return <div ref={containerRef} style={{ height: "100%", width: "100%", display: active ? "block" : "none" }} />;
});

export default TerminalSession;
export { RECONNECT_DELAY_MS };
