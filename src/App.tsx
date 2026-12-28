/*
 * Copyright (C) 2026 David Byers dba Byers Brands
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

import { useState, useEffect, useCallback, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { ChatPeerTarget, PersonaProfile, UserPreferences, VaultStatus } from "./lib/types";
import { DEFAULT_USER_PREFERENCES } from "./lib/types";
import { inactivityMinutesToMs, loadUserPreferences, saveUserPreferences } from "./lib/appLock";
import { checkAndBootstrapSponsor } from "./lib/authBridge";
import AppLockOverlay, { type PendingUnlockRequest } from "./components/auth/AppLockOverlay";
import FirstRunSeedGate from "./components/auth/FirstRunSeedGate";
import FirstRunGateway from "./components/onboarding/FirstRunGateway";
import GlobalStatusBar from "./components/GlobalStatusBar";
import ServiceSwitchPanel from "./components/ServiceSwitchPanel";
import KeysManager from "./components/KeysManager";
import DeveloperTools from "./components/DeveloperTools";
import TrustAssets from "./components/TrustAssets";
import WsSignPopup from "./components/WsSignPopup";
import ProjectZero from "./components/enclave/ProjectZero";
import WhatsNewBanner from "./components/updater/WhatsNewBanner";
import ShortcutHelpModal from "./components/ShortcutHelpModal";
import { openExternalUrl, getChatAppUrl } from "./lib/externalLauncher";
import { SimpleModeContext } from "./context/SimpleModeContext";
import "./App.css";

type TabId =
  | "enclave"
  | "assets"
  | "vault"
  | "services"
  | "devtools"
  | "signer";

interface TabDef {
  id: TabId;
  label: string;
  icon: string;
  devOnly?: boolean;
}

const TABS: TabDef[] = [
  { id: "enclave", label: "Enclave", icon: "🛡️" },
  { id: "vault", label: "Vault & Security", icon: "🔑" },
  { id: "services", label: "Node Services", icon: "🖥️" },
  { id: "devtools", label: "Developer Tools", icon: "🛠️", devOnly: true },
];

const DEV_MODE_KEY = "iyou_home_dev_mode";

function App() {
  const [activeTab, setActiveTab] = useState<TabId>("enclave");
  const [activeProfile, setActiveProfile] = useState<PersonaProfile | null>(null);
  const [showDevMode, setShowDevMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem(DEV_MODE_KEY) === "true";
    } catch {
      return false;
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem(DEV_MODE_KEY, String(showDevMode));
    } catch {
      // localStorage unavailable — state-only
    }
  }, [showDevMode]);

  // App-lock / first-run seed-gate state.
  const [prefs, setPrefs] = useState<UserPreferences | null>(null);

  // Apply appearance theme
  useEffect(() => {
    const theme = prefs?.appearance || "obsidian";
    document.documentElement.setAttribute("data-theme", theme);
    if (theme === "obsidian") {
      document.body.classList.add("dark", "obsidian-theme");
      document.body.classList.remove("light", "daylight-theme");
      document.documentElement.classList.add("dark", "obsidian-theme");
      document.documentElement.classList.remove("light", "daylight-theme");
    } else {
      document.body.classList.add("light", "daylight-theme");
      document.body.classList.remove("dark", "obsidian-theme");
      document.documentElement.classList.add("light", "daylight-theme");
      document.documentElement.classList.remove("dark", "obsidian-theme");
    }
  }, [prefs?.appearance]);

  const handleToggleTheme = useCallback(async () => {
    const currentTheme = prefs?.appearance || "obsidian";
    const nextTheme = currentTheme === "obsidian" ? "daylight" : "obsidian";
    const current = prefs || {
      ...DEFAULT_USER_PREFERENCES,
      appearance: nextTheme,
    };
    const updated: UserPreferences = { ...current, appearance: nextTheme };
    setPrefs(updated);
    try {
      await saveUserPreferences(updated);
    } catch {
      try {
        localStorage.setItem("iyou_home_appearance", nextTheme);
      } catch {}
    }
  }, [prefs]);

  const handleToggleSimpleMode = useCallback(async (enabledOverride?: boolean | unknown) => {
    const currentVal = prefs?.simple_mode ?? false;
    const nextVal = typeof enabledOverride === "boolean" ? enabledOverride : !currentVal;
    const current = prefs || {
      ...DEFAULT_USER_PREFERENCES,
      simple_mode: nextVal,
    };
    const updated: UserPreferences = { ...current, simple_mode: nextVal };
    setPrefs(updated);
    try {
      await saveUserPreferences(updated);
    } catch {
      try {
        localStorage.setItem("iyou_home_simple_mode", String(nextVal));
      } catch {}
    }
  }, [prefs]);
  // Vault lifecycle: null until the boot query resolves.
  const [vaultStatus, setVaultStatus] = useState<VaultStatus | null>(null);
  // True while the onboarding gateway is on screen. Stays true across the
  // Create ceremony (when the vault flips to Ready on disk but the user has
  // not yet finished writing down the seed) so the gateway never unmounts
  // mid-ceremony. Cleared by `handleInitialized` after services start.
  const [gatewayActive, setGatewayActive] = useState(false);
  const [isAppLocked, setIsAppLocked] = useState(false);
  const [pendingUnlockRequest, setPendingUnlockRequest] = useState<PendingUnlockRequest | null>(null);
  const [pendingEncryptedShareOpen, setPendingEncryptedShareOpen] = useState(false);
  const [shareOpenNonce, setShareOpenNonce] = useState(0);
  const isAppLockedRef = useRef(isAppLocked);
  const [showShortcutsModal, setShowShortcutsModal] = useState(false);
  const lastActivityRef = useRef<number>(Date.now());
  const inactivityTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const isVaultReady = vaultStatus === "Ready";
  const vaultExists = vaultStatus !== null && vaultStatus !== "Uninitialized";
  const showGateway =
    vaultStatus === "Uninitialized" || gatewayActive;

  /** Re-query the vault lifecycle from the backend. */
  const checkVaultStatus = useCallback(async (): Promise<VaultStatus> => {
    const status = await invoke<VaultStatus>("get_vault_status").catch(
      () => "Uninitialized" as VaultStatus,
    );
    setVaultStatus(status);
    setGatewayActive(status === "Uninitialized");
    return status;
  }, []);

  /** Fired by the gateway once the vault is provisioned: start the deferred
   *  daemon fleet (SigBridge + auto-start services) and enter the app. */
  const handleInitialized = useCallback(async () => {
    try {
      await invoke("start_ready_services");
    } catch {
      // Daemons are best-effort and must never block navigation.
    }
    const [status, loadedPrefs] = await Promise.all([
      checkVaultStatus(),
      loadUserPreferences().catch(() => null),
    ]);
    if (loadedPrefs) {
      setPrefs(loadedPrefs);
    }
    if (status === "Ready") {
      try {
        const active = await invoke<PersonaProfile>("get_active_profile");
        if (active) setActiveProfile(active);
      } catch {
        // best-effort
      }
    }
    void checkAndBootstrapSponsor();
  }, [checkVaultStatus]);

  /** Fired after a factory wipe leaves the vault Uninitialized: clear
   *  in-memory persona/lock state and refresh vault status so App immediately
   *  routes back to FirstRunGateway. */
  const handleVaultWiped = useCallback(async () => {
    setActiveProfile(null);
    setIsAppLocked(false);
    setPendingUnlockRequest(null);
    setActiveTab("enclave");
    await checkVaultStatus();
  }, [checkVaultStatus]);

  const unlockApp = useCallback(() => {
    lastActivityRef.current = Date.now();
    setPendingUnlockRequest(null);
    setIsAppLocked(false);
  }, []);

  const handleCancelPendingUnlock = useCallback(() => {
    setPendingUnlockRequest(null);
  }, []);

  const handleSeedConfirmed = useCallback(() => {
    setPrefs((prev) => (prev ? { ...prev, seed_backup_confirmed: true } : prev));
  }, []);

  const handleLockPreferencesChange = useCallback(
    (next: UserPreferences) => {
      const wasEnabled = prefs?.app_lock_enabled ?? false;
      setPrefs(next);
      if (next.app_lock_enabled && !wasEnabled) {
        lastActivityRef.current = Date.now();
        setIsAppLocked(true);
      } else if (!next.app_lock_enabled) {
        lastActivityRef.current = Date.now();
        setIsAppLocked(false);
      }
    },
    [prefs?.app_lock_enabled],
  );

  // Load active persona / profile on boot
  useEffect(() => {
    let mounted = true;
    (async () => {
      try {
        const active = await invoke<PersonaProfile>("get_active_profile");
        if (mounted && active) {
          setActiveProfile(active);
          void checkAndBootstrapSponsor();
          return;
        }
      } catch {
        // Fallback for empty or legacy vaults
        try {
          const profiles = await invoke<PersonaProfile[]>("list_profiles");
          if (!mounted || !profiles || profiles.length === 0) return;
          const active =
            profiles.find((p) => p.active === true) ||
            profiles.find((p) => (p.level === 1 || p.derivation_index === 1) && !p.is_system_reserved) ||
            profiles.find((p) => p.level !== 0 && p.derivation_index !== 0) ||
            null;
          if (active) {
            setActiveProfile(active);
            void checkAndBootstrapSponsor();
          }
        } catch {
          // best-effort
        }
      }
    })();
    return () => {
      mounted = false;
    };
  }, []);

  // Listen for active profile changes and vault wipe events emitted by the backend
  useEffect(() => {
    let unlistenProfilePromise = listen<PersonaProfile | null>("profile://changed", (event) => {
      setActiveProfile(event.payload ?? null);
    });
    let unlistenWipedPromise = listen("vault://wiped", () => {
      void handleVaultWiped();
    });

    return () => {
      unlistenProfilePromise.then((unlisten) => unlisten()).catch(() => {});
      unlistenWipedPromise.then((unlisten) => unlisten()).catch(() => {});
    };
  }, [handleVaultWiped]);

  // Load stored preferences + vault lifecycle once at boot. A greenfield
  // vault ("Uninitialized") never enables the app lock and routes straight to
  // the onboarding gateway.
  useEffect(() => {
    let mounted = true;
    (async () => {
      const [loadedPrefs, status, enclaveStatus] = await Promise.all([
        loadUserPreferences(),
        invoke<VaultStatus>("get_vault_status").catch(
          () => "Uninitialized" as VaultStatus,
        ),
        invoke<{ locked?: boolean }>("get_enclave_status").catch(() => null),
      ]);
      if (!mounted) return;
      setPrefs(loadedPrefs);
      setVaultStatus(status);
      setGatewayActive(status === "Uninitialized");
      const hasVault = status === "Ready";
      const shouldLock =
        hasVault && (
          (loadedPrefs.app_lock_enabled && (!!loadedPrefs.app_lock_pin_hash || !!loadedPrefs.app_lock_prf_hash)) ||
          enclaveStatus?.locked === true
        );
      setIsAppLocked(shouldLock);
    })();
    return () => {
      mounted = false;
    };
  }, []);

  // SEC-005: Replace periodic 5s inactivity polling with a single resettable
  // setTimeout scheduled for the exact inactivity deadline. Only arms when the
  // vault is Ready, unlocked, app lock is enabled, and timeoutMs > 0.
  useEffect(() => {
    const timeoutMs = inactivityMinutesToMs(prefs?.inactivity_timeout_minutes ?? 0);
    const isArmed = Boolean(
      prefs?.app_lock_enabled && isVaultReady && !isAppLocked && timeoutMs > 0,
    );

    const clearInactivityTimer = () => {
      if (inactivityTimerRef.current !== null) {
        clearTimeout(inactivityTimerRef.current);
        inactivityTimerRef.current = null;
      }
    };

    if (!isArmed) {
      clearInactivityTimer();
      return;
    }

    const scheduleDeadline = (delayMs: number) => {
      clearInactivityTimer();
      if (delayMs <= 0) {
        setIsAppLocked(true);
        return;
      }
      inactivityTimerRef.current = setTimeout(() => {
        inactivityTimerRef.current = null;
        const elapsed = Date.now() - lastActivityRef.current;
        if (elapsed >= timeoutMs) {
          setIsAppLocked(true);
        } else {
          scheduleDeadline(timeoutMs - elapsed);
        }
      }, delayMs);
    };

    const resetActivity = () => {
      lastActivityRef.current = Date.now();
      scheduleDeadline(timeoutMs);
    };

    const onVisibilityChange = () => {
      if (document.visibilityState === "visible") {
        const elapsed = Date.now() - lastActivityRef.current;
        if (elapsed >= timeoutMs) {
          clearInactivityTimer();
          setIsAppLocked(true);
        } else {
          lastActivityRef.current = Date.now();
          scheduleDeadline(timeoutMs);
        }
      }
    };

    const initialRemaining = Math.max(
      0,
      timeoutMs - (Date.now() - lastActivityRef.current),
    );
    scheduleDeadline(initialRemaining);

    const events: (keyof WindowEventMap)[] = ["mousemove", "keydown", "touchstart"];
    events.forEach((event) =>
      window.addEventListener(event, resetActivity, { passive: true }),
    );
    document.addEventListener("visibilitychange", onVisibilityChange);

    return () => {
      clearInactivityTimer();
      events.forEach((event) => window.removeEventListener(event, resetActivity));
      document.removeEventListener("visibilitychange", onVisibilityChange);
    };
  }, [
    prefs?.app_lock_enabled,
    prefs?.inactivity_timeout_minutes,
    isVaultReady,
    isAppLocked,
  ]);

  // Listen for native system tray and backend enclave lock/unlock push events.
  useEffect(() => {
    let unlistenLock: (() => void) | undefined;
    let unlistenEnclaveLocked: (() => void) | undefined;
    let unlistenEnclaveUnlocked: (() => void) | undefined;
    let unlistenStatusChanged: (() => void) | undefined;
    let unlistenUnlockRequested: (() => void) | undefined;

    const handleLock = () => {
      setIsAppLocked(true);
    };

    const handleUnlock = () => {
      lastActivityRef.current = Date.now();
      setPendingUnlockRequest(null);
      setIsAppLocked(false);
    };

    listen("app://lock", handleLock).then((fn) => {
      unlistenLock = fn;
    }).catch(() => {});

    listen("enclave-locked", handleLock).then((fn) => {
      unlistenEnclaveLocked = fn;
    }).catch(() => {});

    listen("enclave-unlocked", handleUnlock).then((fn) => {
      unlistenEnclaveUnlocked = fn;
    }).catch(() => {});

    listen<{ locked?: boolean }>("enclave://status-changed", (event) => {
      if (event.payload && typeof event.payload.locked === "boolean") {
        if (event.payload.locked) {
          setIsAppLocked(true);
        } else {
          lastActivityRef.current = Date.now();
          setPendingUnlockRequest(null);
          setIsAppLocked(false);
        }
      }
    }).then((fn) => {
      unlistenStatusChanged = fn;
    }).catch(() => {});

    listen<{ origin?: string | null; action?: string | null; pending_count?: number }>(
      "enclave://unlock-requested",
      (event) => {
        const count = event.payload?.pending_count ?? 0;
        const action = event.payload?.action?.trim();
        if (count <= 0 || !action) {
          setPendingUnlockRequest(null);
          return;
        }
        setPendingUnlockRequest((prev) => ({
          origin: event.payload?.origin ?? null,
          action,
          pendingCount: count,
          nonce: (prev?.nonce ?? 0) + 1,
        }));
      },
    ).then((fn) => {
      unlistenUnlockRequested = fn;
    }).catch(() => {});

    return () => {
      unlistenLock?.();
      unlistenEnclaveLocked?.();
      unlistenEnclaveUnlocked?.();
      unlistenStatusChanged?.();
      unlistenUnlockRequested?.();
    };
  }, []);

  // System-tray "Encrypted Share" quick action: open QuickDispatchModal
  // directly on the Encrypted Share tab when unlocked; when locked, keep
  // the unlock overlay up and remember the pending open intent.
  useEffect(() => {
    isAppLockedRef.current = isAppLocked;
  }, [isAppLocked]);

  useEffect(() => {
    let unlistenShare: (() => void) | undefined;
    listen("enclave://open-encrypted-share", () => {
      if (isAppLockedRef.current) {
        setPendingEncryptedShareOpen(true);
        setIsAppLocked(true);
      } else {
        setShareOpenNonce((n) => n + 1);
      }
    })
      .then((fn) => {
        unlistenShare = fn;
      })
      .catch(() => {});
    return () => {
      unlistenShare?.();
    };
  }, []);

  useEffect(() => {
    if (!isAppLocked && pendingEncryptedShareOpen) {
      setPendingEncryptedShareOpen(false);
      setShareOpenNonce((n) => n + 1);
    }
  }, [isAppLocked, pendingEncryptedShareOpen]);

  // Prevent default browser right-click context menu in production.
  useEffect(() => {
    const handleContextMenu = (e: MouseEvent) => {
      const isProd =
        import.meta.env.PROD ||
        (globalThis as any).process?.env?.NODE_ENV === "production";
      if (isProd) {
        e.preventDefault();
      }
    };
    window.addEventListener("contextmenu", handleContextMenu);
    return () => window.removeEventListener("contextmenu", handleContextMenu);
  }, []);

  // Keep the backend enclave lock flag in sync with the frontend lock state.
  // This gates external signing at the signature bridge while locked.
  useEffect(() => {
    invoke("set_enclave_locked", { locked: isAppLocked }).catch(() => {});
  }, [isAppLocked]);

  const handleLockEnclave = useCallback(() => {
    setShowShortcutsModal(false);
    setIsAppLocked(true);
    invoke("enclave_lock").catch(() => {});
  }, []);

  // Global workstation keyboard shortcuts:
  // - Cmd/Ctrl + L: Lock enclave immediately
  // - Cmd/Ctrl + 1/2/3 (/4 in Dev Mode): Switch primary workspace tabs
  // - ? (without Cmd/Ctrl/Alt): Toggle keyboard shortcuts cheat-sheet
  useEffect(() => {
    if (isAppLocked || showGateway || !isVaultReady) return;

    const isEditableTarget = (target: EventTarget | null): boolean => {
      if (!(target instanceof HTMLElement)) return false;
      const tag = target.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
      if (target.isContentEditable) return true;
      return Boolean(target.closest('[contenteditable="true"]'));
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if (isEditableTarget(e.target)) return;

      const hasPrimaryModifier = e.metaKey || e.ctrlKey;
      if (hasPrimaryModifier && !e.altKey && !e.shiftKey) {
        const lower = e.key.toLowerCase();
        if (lower === "l") {
          e.preventDefault();
          handleLockEnclave();
          return;
        }
        if (e.key === "1") {
          e.preventDefault();
          setActiveTab("enclave");
          return;
        }
        if (e.key === "2") {
          e.preventDefault();
          setActiveTab("vault");
          return;
        }
        if (e.key === "3") {
          e.preventDefault();
          setActiveTab("services");
          return;
        }
        if (e.key === "4" && showDevMode) {
          e.preventDefault();
          setActiveTab("devtools");
          return;
        }
      }

      if (e.key === "?" && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        setShowShortcutsModal((prev) => !prev);
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isAppLocked, showGateway, isVaultReady, showDevMode, handleLockEnclave]);

  // External chat handoff: launch standalone iyou_chat satellite with target peer
  const openChat = useCallback((target: ChatPeerTarget) => {
    void openExternalUrl(getChatAppUrl(target.peerId));
  }, []);

  const visibleTabs = TABS.filter((t) => !t.devOnly || showDevMode);

  // Boot splash while the vault lifecycle query is in flight — avoids
  // flashing the gateway (or the tabs) before the backend answers.
  if (vaultStatus === null) {
    return (
      <div
        data-testid="boot-splash"
        style={{
          position: "fixed",
          inset: 0,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          background: "#0f172a",
          color: "#a5b4fc",
          fontFamily:
            "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
          fontSize: "0.95rem",
        }}
      >
        Initializing sovereign enclave…
      </div>
    );
  }

  // Corrupt vault: a terminal state that must never be silently regenerated.
  // The damaged file was quarantined by the backend; guide the user to their
  // recovery path instead of offering a destructive bootstrap.
  if (vaultStatus === "Corrupt") {
    return (
      <div
        data-testid="corrupt-vault-screen"
        style={{
          position: "fixed",
          inset: 0,
          overflow: "auto",
          background:
            "linear-gradient(160deg, #1e1b4b 0%, #312e81 50%, #4338ca 100%)",
          display: "flex",
          alignItems: "flex-start",
          justifyContent: "center",
          padding: "3rem 1.5rem",
          fontFamily: "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
          color: "#e0e7ff",
        }}
      >
        <div
          style={{
            background: "rgba(255,255,255,0.04)",
            border: "1px solid rgba(199, 210, 254, 0.2)",
            borderRadius: "16px",
            padding: "2rem",
            maxWidth: "680px",
            width: "100%",
          }}
        >
          <h2 style={{ margin: "0 0 0.5rem 0", color: "#fff" }}>
            ⚠️ Vault Corrupted
          </h2>
          <p style={{ fontSize: "0.95rem", color: "#c7d2fe", lineHeight: 1.6 }}>
            Your vault file could not be loaded and was quarantined to a
            <code> .corrupt_*.bak </code> backup rather than being destroyed.
            Your identity has <strong>not</strong> been regenerated.
          </p>
          <p style={{ fontSize: "0.9rem", color: "#c7d2fe", lineHeight: 1.6 }}>
            Restore from an encrypted <strong>.iyoubackup</strong> archive or
            your written master seed on a fresh install. If you need
            assistance, keep your seed phrase and backup files safe and contact
            support.
          </p>
        </div>
      </div>
    );
  }

  // First-run onboarding gateway: no tabs, no status bar, no daemons. The
  // gateway stays mounted through the seed ceremony until `onInitialized`.
  if (showGateway) {
    return (
      <SimpleModeContext.Provider
        value={{
          simpleMode: prefs?.simple_mode ?? false,
          setSimpleMode: handleToggleSimpleMode,
        }}
      >
        <FirstRunGateway
          onInitialized={() => {
            void handleInitialized();
          }}
        />
        {isAppLocked && (
          <AppLockOverlay
            pinHash={prefs?.app_lock_pin_hash ?? null}
            prfHash={prefs?.app_lock_prf_hash ?? null}
            autoLockMinutes={prefs?.inactivity_timeout_minutes ?? 15}
            lockMode={prefs?.enclave_lock_mode ?? "biometric_only"}
            pendingUnlockRequest={pendingUnlockRequest}
            onCancelPendingUnlock={handleCancelPendingUnlock}
            onUnlock={unlockApp}
          />
        )}
      </SimpleModeContext.Provider>
    );
  }

  return (
    <SimpleModeContext.Provider
      value={{
        simpleMode: prefs?.simple_mode ?? false,
        setSimpleMode: handleToggleSimpleMode,
      }}
    >
      <WsSignPopup isAppLocked={isAppLocked} />
      <header className="sticky-nav-shell">
        <GlobalStatusBar
          onNavigateEnclave={() => setActiveTab("enclave")}
          activeProfile={activeProfile}
          setActiveProfile={setActiveProfile}
          theme={prefs?.appearance || "obsidian"}
          onThemeToggle={handleToggleTheme}
          simpleMode={prefs?.simple_mode ?? false}
          onSimpleModeToggle={handleToggleSimpleMode}
          isLocked={isAppLocked}
          onLock={handleLockEnclave}
          onUnlockRequest={() => setIsAppLocked(true)}
          shareOpenNonce={shareOpenNonce}
        />

        <nav className="tabs-nav-bar" aria-label="Main Navigation">
          <div className="tabs-nav-inner">
            <div className="tabs tabs-segmented-track">
              {visibleTabs.map((tab) => (
                <button
                  key={tab.id}
                  className={`tabs-segmented-button ${activeTab === tab.id ? "active" : ""}`}
                  onClick={() => setActiveTab(tab.id)}
                >
                  <span className="tab-icon">{tab.icon}</span>
                  <span className="tab-label">{tab.label}</span>
                </button>
              ))}
            </div>
          </div>
        </nav>
      </header>

      <main className="container">
        {!isAppLocked && !showGateway && isVaultReady && (!prefs || prefs.seed_backup_confirmed) && (
          <WhatsNewBanner />
        )}
        <div className="tab-content">
          {activeTab === "enclave" && (
            <ProjectZero
              onRequestChat={openChat}
              activeProfile={activeProfile}
              setActiveProfile={setActiveProfile}
              isLocked={isAppLocked}
            />
          )}
          {activeTab === "assets" && <TrustAssets />}
          {activeTab === "vault" && (
            <KeysManager
              prefs={prefs}
              onLockSettingsChange={handleLockPreferencesChange}
              onVaultWiped={handleVaultWiped}
              activeProfile={activeProfile}
              setActiveProfile={setActiveProfile}
            />
          )}
          {activeTab === "services" && <ServiceSwitchPanel />}
          {(activeTab === "devtools" || activeTab === "signer") && showDevMode && (
            <DeveloperTools activeProfile={activeProfile} />
          )}
        </div>

        {/* Footer with Dev Mode Toggle & Keyboard Shortcuts Trigger */}
        <div className="app-footer" style={{ gap: "1.25rem", alignItems: "center", flexWrap: "wrap" }}>
          <label className="dev-mode-toggle">
            <input
              type="checkbox"
              checked={showDevMode}
              onChange={(e) => setShowDevMode(e.target.checked)}
            />
            Developer Mode
          </label>
          <button
            type="button"
            data-testid="shortcuts-trigger-btn"
            onClick={() => setShowShortcutsModal(true)}
            style={{
              background: "transparent",
              border: "1px solid var(--border-card)",
              borderRadius: "6px",
              color: "var(--text-muted)",
              fontSize: "0.78rem",
              padding: "0.2rem 0.55rem",
              cursor: "pointer",
              display: "inline-flex",
              alignItems: "center",
              gap: "0.3rem",
            }}
          >
            {"\u2328\uFE0F"} Shortcuts (?)
          </button>
        </div>
      </main>

      {/* Workstation Keyboard Shortcuts Cheat-Sheet */}
      <ShortcutHelpModal
        isOpen={showShortcutsModal}
        onClose={() => setShowShortcutsModal(false)}
        showDevMode={showDevMode}
      />

      {/* App Lock Overlay */}
      {isAppLocked && (
        <AppLockOverlay
          pinHash={prefs?.app_lock_pin_hash ?? null}
          prfHash={prefs?.app_lock_prf_hash ?? null}
          autoLockMinutes={prefs?.inactivity_timeout_minutes ?? 15}
          lockMode={prefs?.enclave_lock_mode ?? "biometric_only"}
          pendingUnlockRequest={pendingUnlockRequest}
          onCancelPendingUnlock={handleCancelPendingUnlock}
          onUnlock={unlockApp}
        />
      )}

      {/* First-Run Master Seed Confirmation Gate (legacy vaults that predate
          the onboarding gateway; the gateway itself completes this ceremony) */}
      {!isAppLocked && !showGateway && vaultExists && prefs && !prefs.seed_backup_confirmed && (
        <FirstRunSeedGate onConfirmed={handleSeedConfirmed} />
      )}
    </SimpleModeContext.Provider>
  );
}

export default App;
