import { useEffect, useRef } from "react";
import type { FitAddon } from "@xterm/addon-fit";
import type { Terminal } from "xterm";
import { useAuth } from "../auth/AuthProvider";
import { useTranslation } from "../i18n/I18nProvider";
import { resolveWsBaseUrl } from "../utils/wsUrl";
import { authenticateWebSocket } from "../utils/wsAuth";

const authEnabled = import.meta.env.VITE_AUTH_ENABLED !== "false";

type ConsoleTerminalProps = {
  sessionKey: number;
  onStatusChange?: (status: "connecting" | "connected" | "disconnected" | "error") => void;
};

export function ConsoleTerminal({ sessionKey, onStatusChange }: ConsoleTerminalProps) {
  const { t } = useTranslation();
  const containerRef = useRef<HTMLDivElement>(null);
  const terminalRef = useRef<Terminal | null>(null);
  const fitAddonRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const onStatusChangeRef = useRef(onStatusChange);
  const { token, ready, authenticated } = useAuth();
  const tokenRef = useRef(token);
  tokenRef.current = token;

  useEffect(() => {
    onStatusChangeRef.current = onStatusChange;
  }, [onStatusChange]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container || !ready || (authEnabled && !authenticated)) return;

    let disposed = false;
    let term: Terminal | null = null;
    let fitAddon: FitAddon | null = null;
    let ws: WebSocket | null = null;
    let dataDisposable: { dispose: () => void } | null = null;
    let resizeObserver: ResizeObserver | null = null;

    const sendResize = () => {
      if (disposed || !term || !fitAddon || !ws || ws.readyState !== WebSocket.OPEN) return;
      fitAddon.fit();
      ws.send(
        JSON.stringify({
          type: "resize",
          cols: term.cols,
          rows: term.rows,
        })
      );
    };
    const focusTerminal = () => term?.focus();

    onStatusChangeRef.current?.("connecting");

    void (async () => {
      const [{ Terminal: TermCtor }, { FitAddon: FitCtor }] = await Promise.all([
        import("xterm"),
        import("@xterm/addon-fit"),
        import("xterm/css/xterm.css"),
      ]);
      if (disposed) return;

      term = new TermCtor({
        cursorBlink: true,
        fontSize: 14,
        fontFamily: "Consolas, 'Courier New', monospace",
        theme: {
          background: "#15171c",
          foreground: "#d2d2d2",
          cursor: "#2b9af3",
          selectionBackground: "rgba(43, 154, 243, 0.35)",
        },
        convertEol: true,
      });
      fitAddon = new FitCtor();
      term.loadAddon(fitAddon);
      term.open(container);
      fitAddon.fit();
      term.focus();

      terminalRef.current = term;
      fitAddonRef.current = fitAddon;

      const wsBase = resolveWsBaseUrl();
      ws = new WebSocket(`${wsBase}/api/v1/ws/console`);
      ws.binaryType = "arraybuffer";
      wsRef.current = ws;

      ws.onopen = () => {
        if (disposed || !term) return;
        authenticateWebSocket(ws!, tokenRef.current, authEnabled);
        onStatusChangeRef.current?.("connected");
        sendResize();
        term.focus();
      };

      ws.onmessage = (event) => {
        if (disposed || !term) return;
        if (typeof event.data === "string") {
          term.write(event.data);
        } else {
          term.write(new Uint8Array(event.data));
        }
      };

      ws.onerror = () => {
        if (disposed || !term) return;
        onStatusChangeRef.current?.("error");
        term.writeln("\r\n\x1b[31mОшибка подключения к консоли.\x1b[0m");
      };

      ws.onclose = () => {
        if (disposed || !term) return;
        onStatusChangeRef.current?.("disconnected");
        term.writeln("\r\n\x1b[33mСессия завершена.\x1b[0m");
      };

      dataDisposable = term.onData((data) => {
        if (!disposed && ws && ws.readyState === WebSocket.OPEN) {
          ws.send(new TextEncoder().encode(data));
        }
      });

      container.addEventListener("click", focusTerminal);
      resizeObserver = new ResizeObserver(() => sendResize());
      resizeObserver.observe(container);
      window.addEventListener("resize", sendResize);
    })();

    return () => {
      disposed = true;
      dataDisposable?.dispose();
      container.removeEventListener("click", focusTerminal);
      resizeObserver?.disconnect();
      window.removeEventListener("resize", sendResize);
      if (ws && (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING)) {
        ws.close();
      }
      wsRef.current = null;
      if (term?.element) term.dispose();
      terminalRef.current = null;
      fitAddonRef.current = null;
    };
  }, [authenticated, ready, sessionKey]);

  return (
    <div className="pf-console-terminal">
      <div className="pf-console-terminal__titlebar">
        <span className="pf-console-terminal__title">{t("console.windowTitle")}</span>
      </div>
      <div ref={containerRef} className="pf-console-terminal__screen" />
    </div>
  );
}
