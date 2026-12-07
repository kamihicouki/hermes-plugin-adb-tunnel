// Copyright 2026 hermes-plugin-adb-tunnel contributors
// SPDX-License-Identifier: Apache-2.0
//
// Zero-build Hermes Dashboard plugin UI (uses window.__HERMES_PLUGIN_SDK__ v1.1.0).
(function () {
  const sdk = window.__HERMES_PLUGIN_SDK__;
  const registry = window.__HERMES_PLUGINS__;
  if (!sdk || !registry) {
    return;
  }

  const React = sdk.React;
  const h = React.createElement;
  const { useState, useEffect, useCallback } = sdk.hooks;
  const { Card, CardHeader, CardTitle, CardContent, Badge, Button, Input, Label } = sdk.components;
  const authedFetch = sdk.authedFetch || window.fetch.bind(window);
  const API_BASE = "/api/plugins/adb-tunnel";

  function fmtBytes(n) {
    const v = Number(n || 0);
    if (v < 1024) return v + " B";
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + " KB";
    if (v < 1024 * 1024 * 1024) return (v / (1024 * 1024)).toFixed(2) + " MB";
    return (v / (1024 * 1024 * 1024)).toFixed(2) + " GB";
  }

  function fmtDuration(sec) {
    const s = Math.max(0, Math.floor(Number(sec || 0)));
    if (s < 60) return s + "s";
    const m = Math.floor(s / 60);
    if (m < 60) return m + "m " + (s % 60) + "s";
    const hr = Math.floor(m / 60);
    if (hr < 24) return hr + "h " + (m % 60) + "m";
    const d = Math.floor(hr / 24);
    return d + "d " + (hr % 24) + "h";
  }

  function fmtTime(ts) {
    if (!ts) return "-";
    try {
      return new Date(Number(ts) * 1000).toLocaleString();
    } catch (_) {
      return "-";
    }
  }

  async function apiJson(path, opts) {
    const res = await authedFetch(API_BASE + path, Object.assign({
      headers: { "Content-Type": "application/json" },
    }, opts || {}));
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { detail: text };
    }
    if (!res.ok) {
      throw new Error(data.detail || data.error || ("HTTP " + res.status));
    }
    return data;
  }

  function AdbTunnelDashboard() {
    const [status, setStatus] = useState(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState("");
    const [notice, setNotice] = useState("");
    const [busyId, setBusyId] = useState("");

    // Pairing modal state
    const [showPair, setShowPair] = useState(false);
    const [pairLabel, setPairLabel] = useState("");
    const [pairTtl, setPairTtl] = useState("600");
    const [pairMode, setPairMode] = useState("landing");
    const [pairResult, setPairResult] = useState(null);
    const [pairBusy, setPairBusy] = useState(false);

    // Rename state
    const [renameId, setRenameId] = useState("");
    const [renameValue, setRenameValue] = useState("");

    // Alert settings state
    const [alertEnabled, setAlertEnabled] = useState(true);
    const [offlineMin, setOfflineMin] = useState("5");
    const [batLow, setBatLow] = useState("20");
    const [alertDirty, setAlertDirty] = useState(false);
    const [alertBusy, setAlertBusy] = useState(false);

    const refresh = useCallback(async () => {
      try {
        const data = await apiJson("/status");
        setStatus(data);
        setError("");
        if (data.alerts_config && !alertDirty) {
          setAlertEnabled(Boolean(data.alerts_config.enabled));
          setOfflineMin(String(Math.max(1, Math.round((data.alerts_config.offline_threshold_seconds || 300) / 60))));
          setBatLow(String(data.alerts_config.battery_low_threshold || 20));
        }
      } catch (e) {
        setError(String(e.message || e));
      } finally {
        setLoading(false);
      }
    }, [alertDirty]);

    useEffect(() => {
      refresh();
      const timer = setInterval(refresh, 8000);
      return () => clearInterval(timer);
    }, [refresh]);

    async function handleCreatePair() {
      setPairBusy(true);
      setError("");
      try {
        const res = await apiJson("/pair", {
          method: "POST",
          body: JSON.stringify({
            label: pairLabel.trim(),
            ttl_seconds: Math.max(30, Math.min(3600, parseInt(pairTtl || "600", 10) || 600)),
            mode: pairMode,
          }),
        });
        setPairResult(res);
      } catch (e) {
        setError(String(e.message || e));
      } finally {
        setPairBusy(false);
      }
    }

    async function handleProbe(dev) {
      setBusyId("probe:" + dev.device_id);
      setNotice("");
      try {
        const res = await apiJson("/devices/" + encodeURIComponent(dev.device_id) + "/probe", { method: "POST" });
        const batText = res.battery_level != null ? (" | Battery " + res.battery_level + "%") : "";
        setNotice(dev.label + ": ADB " + res.adb_state + batText);
        await refresh();
      } catch (e) {
        setError(String(e.message || e));
      } finally {
        setBusyId("");
      }
    }

    async function handleEvict(dev) {
      setBusyId("evict:" + dev.device_id);
      try {
        await apiJson("/devices/" + encodeURIComponent(dev.device_id) + "/evict", { method: "POST" });
        setNotice("Triggered clean reconnect for " + dev.label);
        await refresh();
      } catch (e) {
        setError(String(e.message || e));
      } finally {
        setBusyId("");
      }
    }

    async function handleRevoke(dev) {
      if (!window.confirm("Revoke key & disconnect " + dev.label + " (" + dev.device_id + ")?")) {
        return;
      }
      setBusyId("revoke:" + dev.device_id);
      try {
        await apiJson("/devices/" + encodeURIComponent(dev.device_id), { method: "DELETE" });
        setNotice("Revoked " + dev.label);
        await refresh();
      } catch (e) {
        setError(String(e.message || e));
      } finally {
        setBusyId("");
      }
    }

    async function handleRenameSubmit(dev) {
      const next = renameValue.trim();
      if (!next) return;
      setBusyId("rename:" + dev.device_id);
      try {
        await apiJson("/devices/" + encodeURIComponent(dev.device_id) + "/rename", {
          method: "POST",
          body: JSON.stringify({ label: next }),
        });
        setRenameId("");
        setRenameValue("");
        setNotice("Renamed device to " + next);
        await refresh();
      } catch (e) {
        setError(String(e.message || e));
      } finally {
        setBusyId("");
      }
    }

    async function handleSaveAlerts() {
      setAlertBusy(true);
      try {
        await apiJson("/alerts", {
          method: "PUT",
          body: JSON.stringify({
            enabled: alertEnabled,
            offline_threshold_seconds: Math.max(60, (parseInt(offlineMin || "5", 10) || 5) * 60),
            battery_low_threshold: Math.max(5, Math.min(95, parseInt(batLow || "20", 10) || 20)),
            cooldown_seconds: 1800,
          }),
        });
        setAlertDirty(false);
        setNotice("Saved alert settings");
        await refresh();
      } catch (e) {
        setError(String(e.message || e));
      } finally {
        setAlertBusy(false);
      }
    }

    function copyText(text, label) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => setNotice("Copied " + label)).catch(() => {});
      }
    }

    const devices = (status && status.devices) || [];
    const alerts = (status && status.alert_history) || [];

    return h("div", { className: "p-6 space-y-6 max-w-6xl mx-auto" },
      h("div", { className: "flex flex-wrap items-center justify-between gap-4" },
        h("div", null,
          h("h1", { className: "text-2xl font-bold tracking-tight" }, "ADB Tunnel Monitor"),
          h("p", { className: "text-sm opacity-70" }, "Cloudflare-ready Reverse SSH (WebSocket + TCP) & Shizuku-free 1-QR Android onboarding")
        ),
        h("div", { className: "flex items-center gap-2" },
          h(Button, { variant: "outline", size: "sm", onClick: refresh }, "Refresh"),
          h(Button, { size: "sm", onClick: () => { setPairResult(null); setShowPair(true); } }, "+ Enroll / Pair Android")
        )
      ),

      error ? h("div", { className: "p-3 rounded border border-red-500/40 bg-red-500/10 text-sm text-red-400" }, error) : null,
      notice ? h("div", { className: "p-3 rounded border border-emerald-500/40 bg-emerald-500/10 text-sm text-emerald-400" }, notice) : null,

      h("div", { className: "grid grid-cols-1 md:grid-cols-4 gap-4" },
        h(Card, null,
          h(CardHeader, { className: "pb-2" }, h(CardTitle, { className: "text-xs uppercase opacity-60" }, "Server / Ingress")),
          h(CardContent, null,
            h("div", { className: "flex items-center gap-2 flex-wrap" },
              h(Badge, { variant: status && status.running ? "default" : "destructive" }, status && status.running ? "ONLINE" : "OFFLINE"),
              status && status.apk_available ? h(Badge, { variant: "outline" }, "APK Ready") : null
            ),
            h("div", { className: "text-xs font-mono opacity-80 mt-2 truncate", title: (status && status.public_endpoint) || "" },
              (status && status.public_endpoint) || (status ? (":" + status.listen_port) : "-")
            ),
            h("div", { className: "text-xs font-mono opacity-60 mt-1 truncate", title: (status && status.host_fingerprint) || "" },
              (status && status.host_fingerprint) || "-"
            )
          )
        ),
        h(Card, null,
          h(CardHeader, { className: "pb-2" }, h(CardTitle, { className: "text-xs uppercase opacity-60" }, "Connected Devices")),
          h(CardContent, null,
            h("div", { className: "text-2xl font-bold font-mono" },
              status ? (status.online_count + " / " + status.device_count) : "-"
            ),
            h("div", { className: "text-xs opacity-60 mt-1" }, "Persistent 127.0.0.1 loopback slots")
          )
        ),
        h(Card, null,
          h(CardHeader, { className: "pb-2" }, h(CardTitle, { className: "text-xs uppercase opacity-60" }, "Tunnel Traffic")),
          h(CardContent, null,
            h("div", { className: "text-sm font-mono" }, "TX: " + fmtBytes(status && status.total_bytes_tx)),
            h("div", { className: "text-sm font-mono mt-1" }, "RX: " + fmtBytes(status && status.total_bytes_rx))
          )
        ),
        h(Card, null,
          h(CardHeader, { className: "pb-2" }, h(CardTitle, { className: "text-xs uppercase opacity-60" }, "24h Stability")),
          h(CardContent, null,
            h("div", { className: "text-sm font-mono" }, "Reconnects: " + ((status && status.total_reconnects_24h) || 0)),
            h("div", { className: "text-sm font-mono mt-1" }, "0ms Evictions: " + ((status && status.total_evictions_24h) || 0))
          )
        )
      ),

      showPair ? h(Card, { className: "border-primary/40" },
        h(CardHeader, { className: "flex flex-row items-center justify-between" },
          h(CardTitle, null, "1-QR Android Onboarding (APK Install + Pairing)"),
          h(Button, { variant: "ghost", size: "sm", onClick: () => setShowPair(false) }, "Close")
        ),
        h(CardContent, { className: "space-y-4" },
          h("div", { className: "grid grid-cols-1 md:grid-cols-4 gap-3 items-end" },
            h("div", null,
              h(Label, null, "Device Label"),
              h(Input, { placeholder: "e.g. pixel9, c2", value: pairLabel, onChange: (e) => setPairLabel(e.target.value) })
            ),
            h("div", null,
              h(Label, null, "TTL (seconds)"),
              h(Input, { type: "number", value: pairTtl, onChange: (e) => setPairTtl(e.target.value) })
            ),
            h("div", null,
              h(Label, null, "Mode"),
              h("select", {
                value: pairMode,
                onChange: (e) => setPairMode(e.target.value),
                className: "w-full h-10 px-3 rounded border border-white/20 bg-black/30 text-sm"
              },
                h("option", { value: "landing" }, "Simple Landing (Default)"),
                h("option", { value: "dynamic" }, "Dynamic Handoff")
              )
            ),
            h(Button, { disabled: pairBusy, onClick: handleCreatePair }, pairBusy ? "Generating..." : "Generate 1-QR")
          ),
          pairResult ? h("div", { className: "flex flex-col md:flex-row gap-6 items-center pt-2" },
            h("img", {
              src: "data:image/svg+xml;base64," + window.btoa(unescape(encodeURIComponent(pairResult.qr_svg || ""))),
              alt: "Hermes ADB 1-QR Onboarding",
              className: "w-56 h-56 bg-white p-2 rounded border"
            }),
            h("div", { className: "space-y-2 flex-1 min-w-0" },
              pairResult.enroll_url ? h("div", { className: "space-y-1" },
                h("div", { className: "text-xs uppercase opacity-60" }, "Scan with Android Camera (APK Download + 1-Tap Pair)"),
                h("div", { className: "text-xs font-mono break-all p-2 rounded bg-emerald-500/10 border border-emerald-500/30" }, pairResult.enroll_url)
              ) : null,
              h("div", { className: "text-sm font-mono" }, "Endpoint: " + pairResult.endpoint),
              h("div", { className: "text-xs font-mono opacity-75 break-all" }, "Host Key Pin: " + pairResult.host_fingerprint),
              h("div", { className: "text-xs font-mono opacity-75 break-all p-2 rounded bg-black/20" }, pairResult.pairing_uri),
              h("div", { className: "flex flex-wrap gap-2" },
                pairResult.enroll_url ? h(Button, { variant: "outline", size: "sm", onClick: () => copyText(pairResult.enroll_url, "1-QR Enroll URL") }, "Copy 1-QR URL") : null,
                h(Button, { variant: "outline", size: "sm", onClick: () => copyText(pairResult.pairing_uri, "Pairing URI") }, "Copy Pairing URI")
              )
            )
          ) : null
        )
      ) : null,

      h(Card, null,
        h(CardHeader, null, h(CardTitle, null, "Paired Android Devices (" + devices.length + ")")),
        h(CardContent, { className: "space-y-4" },
          loading ? h("div", { className: "text-sm opacity-60" }, "Loading devices...") : null,
          !loading && devices.length === 0 ? h("div", { className: "text-sm opacity-60" }, "No devices paired yet. Click '+ Enroll / Pair Android' to scan a 1-QR code.") : null,
          devices.map((dev) => {
            const health = dev.last_health;
            const isRenaming = renameId === dev.device_id;
            return h("div", { key: dev.device_id, className: "p-4 rounded-lg border border-white/10 space-y-3" },
              h("div", { className: "flex flex-wrap items-center justify-between gap-2" },
                h("div", { className: "flex items-center gap-2 flex-wrap" },
                  h(Badge, { variant: dev.online ? "default" : "secondary" }, dev.online ? "ONLINE" : "OFFLINE"),
                  isRenaming
                    ? h("div", { className: "flex items-center gap-2" },
                        h(Input, { value: renameValue, onChange: (e) => setRenameValue(e.target.value), className: "h-8 w-40" }),
                        h(Button, { size: "sm", onClick: () => handleRenameSubmit(dev) }, "Save"),
                        h(Button, { size: "sm", variant: "ghost", onClick: () => setRenameId("") }, "Cancel")
                      )
                    : h("span", { className: "text-base font-semibold" }, dev.label || dev.device_id),
                  h("span", { className: "text-xs font-mono opacity-60" }, dev.device_id),
                  dev.model ? h(Badge, { variant: "outline" }, dev.model) : null
                ),
                h("div", { className: "flex items-center gap-2 flex-wrap" },
                  h(Button, {
                    size: "sm",
                    variant: "outline",
                    onClick: () => copyText("adb -s " + dev.adb_target + " shell", "ADB command")
                  }, dev.adb_target),
                  h(Button, {
                    size: "sm",
                    variant: "outline",
                    disabled: busyId === "probe:" + dev.device_id,
                    onClick: () => handleProbe(dev)
                  }, busyId === "probe:" + dev.device_id ? "Probing..." : "Check ADB / Battery"),
                  h(Button, {
                    size: "sm",
                    variant: "ghost",
                    onClick: () => { setRenameId(dev.device_id); setRenameValue(dev.label || ""); }
                  }, "Rename"),
                  dev.online ? h(Button, {
                    size: "sm",
                    variant: "outline",
                    disabled: busyId === "evict:" + dev.device_id,
                    onClick: () => handleEvict(dev)
                  }, "Reconnect") : null,
                  h(Button, {
                    size: "sm",
                    variant: "destructive",
                    disabled: busyId === "revoke:" + dev.device_id,
                    onClick: () => handleRevoke(dev)
                  }, "Revoke")
                )
              ),
              h("div", { className: "grid grid-cols-2 md:grid-cols-5 gap-2 text-xs font-mono opacity-80" },
                h("div", null, "Peer: " + (dev.peer || "-")),
                h("div", null, dev.online ? ("Uptime: " + fmtDuration(dev.uptime_seconds)) : ("Offline: " + fmtDuration(dev.offline_seconds))),
                h("div", null, "TX/RX: " + fmtBytes(dev.bytes_tx) + " / " + fmtBytes(dev.bytes_rx)),
                h("div", null, "24h Reconn/Evict: " + (dev.reconnect_count_24h || 0) + " / " + (dev.eviction_count_24h || 0)),
                h("div", null, "Last Seen: " + fmtTime(dev.last_seen_at))
              ),
              health ? h("div", { className: "text-xs font-mono p-2 rounded bg-black/20 flex flex-wrap gap-4" },
                h("span", null, "ADB: " + health.adb_state),
                health.battery_level != null ? h("span", null, "Battery: " + health.battery_level + "%" + (health.battery_plugged ? " (Charging)" : "")) : null,
                health.battery_temp_c != null ? h("span", null, "Temp: " + health.battery_temp_c + "°C") : null,
                health.android_version ? h("span", null, "Android " + health.android_version) : null,
                h("span", { className: "opacity-60" }, "Checked: " + fmtTime(health.checked_at)),
                health.error ? h("span", { className: "text-red-400" }, health.error) : null
              ) : null,
              (dev.online && health && health.adb_state === "offline") ? h("div", {
                className: "text-xs p-2.5 rounded border border-amber-500/40 bg-amber-500/10 text-amber-200 leading-relaxed"
              },
                h("div", { className: "font-semibold mb-1" }, "再起動後のローカル ADB 未起動を検出（トンネルは接続中）"),
                h("div", null,
                  "端末側のローカル ADBD が停止しています。再起動後も永続的に自動復旧させるには、端末を Wi-Fi に接続したうえで Hermes ADB Tunnel アプリの ",
                  "「2. Pair Wireless Debugging」（開発者向けオプションで「このネットワークでは常に許可する」にチェック）と ",
                  "「3. Bootstrap Local ADBD Now」を一度完了してください。"
                )
              ) : null
            );
          })
        )
      ),

      h("div", { className: "grid grid-cols-1 md:grid-cols-2 gap-4" },
        h(Card, null,
          h(CardHeader, null, h(CardTitle, { className: "text-base" }, "Alert Thresholds (Server-Side / Zero Client Power)")),
          h(CardContent, { className: "space-y-3" },
            h("label", { className: "flex items-center gap-2 text-sm cursor-pointer" },
              h("input", {
                type: "checkbox",
                checked: alertEnabled,
                onChange: (e) => { setAlertEnabled(e.target.checked); setAlertDirty(true); }
              }),
              "Enable offline & low-battery alerts"
            ),
            h("div", { className: "grid grid-cols-2 gap-3" },
              h("div", null,
                h(Label, null, "Offline Alert (minutes)"),
                h(Input, { type: "number", value: offlineMin, onChange: (e) => { setOfflineMin(e.target.value); setAlertDirty(true); } })
              ),
              h("div", null,
                h(Label, null, "Low Battery Alert (%)"),
                h(Input, { type: "number", value: batLow, onChange: (e) => { setBatLow(e.target.value); setAlertDirty(true); } })
              )
            ),
            h(Button, { size: "sm", disabled: alertBusy, onClick: handleSaveAlerts }, alertBusy ? "Saving..." : "Save Alert Settings")
          )
        ),
        h(Card, null,
          h(CardHeader, null, h(CardTitle, { className: "text-base" }, "Recent Alerts (" + alerts.length + ")")),
          h(CardContent, { className: "space-y-2 max-h-56 overflow-y-auto" },
            alerts.length === 0 ? h("div", { className: "text-xs opacity-60" }, "No alerts triggered.") : null,
            alerts.map((a, idx) =>
              h("div", { key: idx, className: "text-xs font-mono p-2 rounded border border-white/10" },
                h("div", { className: "flex justify-between opacity-70" },
                  h("span", null, "[" + a.kind + "] " + a.label),
                  h("span", null, fmtTime(a.timestamp))
                ),
                h("div", { className: "mt-1" }, a.message)
              )
            )
          )
        )
      )
    );
  }

  registry.register("adb-tunnel", AdbTunnelDashboard);
})();
