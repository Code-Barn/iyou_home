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

import React, { useState, useEffect, useRef, useCallback } from "react";
import { createPortal } from "react-dom";
import { invoke } from "@tauri-apps/api/core";
import { writeText } from "@tauri-apps/plugin-clipboard-manager";
import { open, save } from "@tauri-apps/plugin-dialog";
import type { Profile, UpdateMetadata, UpdatePolicy, UpdatePreferences, UserPreferences } from "../lib/types";
import { DEFAULT_USER_PREFERENCES } from "../lib/types";
import {
  clampSigningGraceMinutes,
  INACTIVITY_TIMEOUT_OPTIONS,
  isValidAppLockPin,
  loadUserPreferences,
  saveUserPreferences,
  sha256Hex,
} from "../lib/appLock";
import DevicePairing from "./DevicePairing";
import UpdateVettingModal from "./updater/UpdateVettingModal";
import FamilyEnclave from "./family/FamilyEnclave";
import DependentsManager from "./DependentsManager";
import EnclaveSegmentedPill from "./ui/EnclaveSegmentedPill";
import InfoTooltip from "./ui/InfoTooltip";
import { useSimpleMode } from "../context/SimpleModeContext";

export interface KeysManagerProps {
  prefs?: UserPreferences | null;
  onLockSettingsChange?: (next: UserPreferences) => void;
  onVaultWiped?: () => void | Promise<void>;
  activeProfile?: Profile | null;
  setActiveProfile?: (profile: Profile | null) => void;
  defaultExpandedPillars?: (1 | 2 | 3)[] | "all";
}

export default function KeysManager({
  prefs: propPrefs,
  onLockSettingsChange,
  onVaultWiped,
  activeProfile: _propActiveProfile,
  setActiveProfile: propSetActiveProfile,
  defaultExpandedPillars = [],
}: KeysManagerProps = {}) {
  const { simpleMode, setSimpleMode } = useSimpleMode();
  const [expandedPillars, setExpandedPillars] = useState<Set<1 | 2 | 3>>(() => {
    if (defaultExpandedPillars === "all") return new Set<1 | 2 | 3>([1, 2, 3]);
    return new Set<1 | 2 | 3>(defaultExpandedPillars);
  });
  const [pairedCount, setPairedCount] = useState<number>(0);
  const [dependentsCount, setDependentsCount] = useState<number>(0);
  const [error, setError] = useState<string | null>(null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [showWipeConfirmModal, setShowWipeConfirmModal] = useState(false);
  const [wipeConfirmInput, setWipeConfirmInput] = useState("");
  const [wipeErrorMsg, setWipeErrorMsg] = useState<string | null>(null);
  const [wipeStatusMsg, setWipeStatusMsg] = useState<string | null>(null);

  // App Lock settings
  const [appPrefs, setAppPrefs] = useState<UserPreferences | null>(propPrefs ?? null);
  const [showPinModal, setShowPinModal] = useState(false);
  const [newPin, setNewPin] = useState("");
  const [confirmPin, setConfirmPin] = useState("");
  const [lockErrorMessage, setLockErrorMessage] = useState<string | null>(null);
  const [lockStatusMessage, setLockStatusMessage] = useState<string | null>(null);
  const [biometricEnrolling, setBiometricEnrolling] = useState(false);

  // Updater settings & rollback
  const [updatePrefs, setUpdatePrefs] = useState<UpdatePreferences>({
    policy: "manual",
    release_channel: "stable",
    custom_manifest_url: null,
    last_checked_at: null,
    ignored_version: null,
  });
  const [updateChecking, setUpdateChecking] = useState(false);
  const [updateStatusMessage, setUpdateStatusMessage] = useState<string | null>(null);
  const [vettedUpdate, setVettedUpdate] = useState<UpdateMetadata | null>(null);
  const [showVettingModal, setShowVettingModal] = useState(false);

  const [hasRollback, setHasRollback] = useState(false);
  const [rollbackLoading, setRollbackLoading] = useState(false);
  const [showRollbackConfirm, setShowRollbackConfirm] = useState(false);
  const [rollbackStatusMessage, setRollbackStatusMessage] = useState<string | null>(null);

  // Hardened Master Seed Reveal
  const [showSeedModal, setShowSeedModal] = useState(false);
  const [seedPin, setSeedPin] = useState("");
  const [seedPinError, setSeedPinError] = useState<string | null>(null);
  const [seedConfirmText, setSeedConfirmText] = useState("");
  const [revealedSeed, setRevealedSeed] = useState<string | null>(null);
  const [seedCopied, setSeedCopied] = useState(false);
  const [seedRemainingSeconds, setSeedRemainingSeconds] = useState(30);
  const [seedAutoDismiss, setSeedAutoDismiss] = useState<ReturnType<typeof setTimeout> | null>(null);
  const seedTimerIntervalRef = useRef<ReturnType<typeof setInterval> | null>(null);

  // Backup Password Modal
  const [showBackupPassword, setShowBackupPassword] = useState(false);
  const [backupPassword, setBackupPassword] = useState("");
  const [backupLoading, setBackupLoading] = useState(false);

  // Restore flow
  const [showRestorePassword, setShowRestorePassword] = useState(false);
  const [restorePassword, setRestorePassword] = useState("");
  const [restoreLoading, setRestoreLoading] = useState(false);
  const [pendingRestoreBytes, setPendingRestoreBytes] = useState<number[] | null>(null);

  // Advanced / Legacy import
  const [importDid, setImportDid] = useState("");
  const [importKey, setImportKey] = useState("");

  // Leaf provisioning bundle import modal (Pillar 1 — Family & Delegations)
  const [showLeafImportModal, setShowLeafImportModal] = useState(false);
  const [leafBundleInput, setLeafBundleInput] = useState("");
  const [leafImportBusy, setLeafImportBusy] = useState(false);
  const [leafImportError, setLeafImportError] = useState<string | null>(null);
  const [leafImportStatus, setLeafImportStatus] = useState<string | null>(null);

  // Global Session Revocation
  const [showRevokeModal, setShowRevokeModal] = useState(false);
  const [revokeLoading, setRevokeLoading] = useState(false);
  const [revokeSuccessMsg, setRevokeSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    invoke<UpdatePreferences>("get_update_preferences")
      .then((p) => {
        if (p) setUpdatePrefs(p);
      })
      .catch(() => {});
    invoke<boolean>("has_rollback_binary")
      .then(setHasRollback)
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (propPrefs) {
      setAppPrefs(propPrefs);
    } else if (propPrefs === undefined) {
      loadUserPreferences().then(setAppPrefs);
    }
  }, [propPrefs]);

  const fetchData = useCallback(async () => {
    try {
      const [did, profiles, devices, dependents] = await Promise.all([
        invoke<string | null>("get_active_did"),
        invoke<Profile[]>("list_profiles"),
        invoke<unknown[]>("pair_list_devices").catch(() => []),
        invoke<unknown[]>("list_dependents").catch(() => []),
      ]);
      if (Array.isArray(devices)) {
        setPairedCount(devices.length);
      }
      if (Array.isArray(dependents)) {
        setDependentsCount(dependents.length);
      }
      if (profiles && profiles.length > 0) {
        const match =
          (did ? profiles.find((p) => p.did === did) : null) ||
          profiles.find((p) => p.active === true) ||
          profiles.find((p) => p.level === 1) ||
          profiles[0];
        if (match && propSetActiveProfile) {
          propSetActiveProfile(match);
        }
      }
    } catch (err: any) {
      setError(err.toString());
    }
  }, [propSetActiveProfile]);

  useEffect(() => {
    fetchData();
  }, [fetchData]);

  // Clean up timers on unmount
  useEffect(() => {
    return () => {
      if (seedTimerIntervalRef.current) clearInterval(seedTimerIntervalRef.current);
      if (seedAutoDismiss) clearTimeout(seedAutoDismiss);
    };
  }, [seedAutoDismiss]);

  // --- Seed Reveal (Hardened) ---
  const openSeedModal = () => {
    setSeedPin("");
    setSeedPinError(null);
    setSeedConfirmText("");
    setRevealedSeed(null);
    setSeedCopied(false);
    setSeedRemainingSeconds(30);
    setShowSeedModal(true);
  };

  const closeSeedModal = () => {
    if (seedTimerIntervalRef.current) clearInterval(seedTimerIntervalRef.current);
    if (seedAutoDismiss) clearTimeout(seedAutoDismiss);
    setSeedAutoDismiss(null);
    setShowSeedModal(false);
    setRevealedSeed(null);
    setSeedPin("");
    setSeedPinError(null);
    setSeedConfirmText("");
    setSeedCopied(false);
  };

  const executeRevealSeed = async () => {
    try {
      const hex = await invoke<string>("reveal_master_seed");
      setRevealedSeed(hex);
      setSeedRemainingSeconds(30);

      if (seedTimerIntervalRef.current) clearInterval(seedTimerIntervalRef.current);
      seedTimerIntervalRef.current = setInterval(() => {
        setSeedRemainingSeconds((prev) => {
          if (prev <= 1) {
            if (seedTimerIntervalRef.current) clearInterval(seedTimerIntervalRef.current);
            return 0;
          }
          return prev - 1;
        });
      }, 1000);

      if (seedAutoDismiss) clearTimeout(seedAutoDismiss);
      const timer = setTimeout(() => {
        closeSeedModal();
      }, 30_000);
      setSeedAutoDismiss(timer);
    } catch (err: any) {
      setError(err.toString());
      closeSeedModal();
    }
  };

  const handleVerifyPinAndReveal = async () => {
    if (!seedPin || seedPin.length !== 6) return;
    try {
      const pinHash = await sha256Hex(seedPin);
      if (pinHash !== appPrefs?.app_lock_pin_hash) {
        setSeedPinError("Incorrect PIN.");
        return;
      }
      setSeedPin("");
      setSeedPinError(null);
      await executeRevealSeed();
    } catch (err: any) {
      setSeedPinError(`Verification failed: ${err.toString()}`);
    }
  };

  const handleVerifyBiometricsAndReveal = async () => {
    try {
      const ok = await invoke<boolean>("verify_biometric_auth", {
        reason: "Verify biometrics to reveal master seed",
      });
      if (ok) {
        await executeRevealSeed();
      }
    } catch {
      setSeedPinError("Biometric verification failed.");
    }
  };

  const handleCopyMasterSeed = async () => {
    if (!revealedSeed) return;
    try {
      await writeText(revealedSeed);
    } catch {
      if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(revealedSeed);
      }
    }
    setSeedCopied(true);
    setTimeout(() => setSeedCopied(false), 2500);
  };

  // --- Backup Export ---
  const handleExportBackup = async () => {
    setBackupPassword("");
    setShowBackupPassword(true);
  };

  const executeExport = async () => {
    if (!backupPassword) return;
    setBackupLoading(true);
    setError(null);
    try {
      const bytes = await invoke<number[]>("create_vault_backup", {
        password: backupPassword,
      });

      const filePath = await save({
        defaultPath: "iyou_home_backup.iyoubackup",
        filters: [{ name: "iyou Backup", extensions: ["iyoubackup"] }],
      });

      if (filePath) {
        await invoke("write_binary_file", {
          path: filePath,
          contents: bytes,
        });
      }

      setShowBackupPassword(false);
      setBackupPassword("");
    } catch (err: any) {
      setError(`Backup export failed: ${err.toString()}`);
    } finally {
      setBackupLoading(false);
    }
  };

  // --- Backup Restore ---
  const handleRestoreBackup = async () => {
    setError(null);
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: "iyou Backup", extensions: ["iyoubackup"] }],
      });

      if (!selected) return;

      const bytes = await invoke<number[]>("read_binary_file", {
        path: selected,
      });

      setPendingRestoreBytes(bytes);
      setRestorePassword("");
      setShowRestorePassword(true);
    } catch (err: any) {
      setError(`Failed to read backup file: ${err.toString()}`);
    }
  };

  const executeRestore = async () => {
    if (!restorePassword || !pendingRestoreBytes) return;
    setRestoreLoading(true);
    setError(null);
    try {
      await invoke("restore_vault_backup", {
        backupBytes: pendingRestoreBytes,
        password: restorePassword,
      });
      setShowRestorePassword(false);
      setRestorePassword("");
      setPendingRestoreBytes(null);
      await fetchData();
    } catch (err: any) {
      setError(`Restore failed: ${err.toString()}`);
    } finally {
      setRestoreLoading(false);
    }
  };

  // --- Vault Wipe & Reset ---
  const handleOpenWipeModal = () => {
    setWipeConfirmInput("");
    setWipeErrorMsg(null);
    setWipeStatusMsg(null);
    setShowWipeConfirmModal(true);
  };

  const handleCloseWipeModal = () => {
    if (isGenerating) return;
    setShowWipeConfirmModal(false);
    setWipeConfirmInput("");
    setWipeErrorMsg(null);
  };

  const handleWipeAndReset = async () => {
    if (wipeConfirmInput.trim() !== "WIPE VAULT") {
      setWipeErrorMsg('Type "WIPE VAULT" exactly to confirm factory reset.');
      return;
    }
    setIsGenerating(true);
    setError(null);
    setWipeErrorMsg(null);
    setWipeStatusMsg(null);
    try {
      const res = await invoke<{
        status?: string;
        preferences?: UserPreferences;
      }>("wipe_and_regenerate_vault");
      if (res?.preferences) {
        setAppPrefs(res.preferences);
        onLockSettingsChange?.(res.preferences);
      }
      propSetActiveProfile?.(null);
      setShowWipeConfirmModal(false);
      setWipeConfirmInput("");
      setWipeStatusMsg(
        "Vault factory wiped. Returning to initial setup...",
      );
      await onVaultWiped?.();
    } catch (err: any) {
      const msg = err?.message ?? String(err);
      setWipeErrorMsg(
        msg.includes("ERR_ENCLAVE_LOCKED")
          ? "Unlock your enclave before factory wiping the vault."
          : `Vault wipe failed: ${msg}`,
      );
    } finally {
      setIsGenerating(false);
    }
  };

  const handlePickLeafBundleForDevice = async () => {
    setLeafImportError(null);
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: "iyou Leaf Bundle JSON", extensions: ["json"] }],
      });
      if (!selected) return;
      const bytes = await invoke<number[]>("read_binary_file", { path: selected });
      setLeafBundleInput(new TextDecoder().decode(new Uint8Array(bytes)));
    } catch (err: unknown) {
      setLeafImportError(`Failed to read bundle file: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleImportLeafBundleForDevice = async () => {
    if (!leafBundleInput.trim()) return;
    setLeafImportBusy(true);
    setLeafImportError(null);
    setLeafImportStatus(null);
    try {
      const res = await invoke<{
        primary_did?: string;
        active_profile?: Profile;
      }>("import_graduated_dependent", {
        bundleJson: leafBundleInput.trim(),
      });
      if (res?.active_profile) {
        propSetActiveProfile?.(res.active_profile);
      }
      await fetchData();
      setShowLeafImportModal(false);
      setLeafBundleInput("");
      setLeafImportStatus(
        res?.primary_did
          ? `Leaf bundle imported on independent root seed (${res.primary_did.slice(0, 22)}…).`
          : "Leaf provisioning bundle imported successfully.",
      );
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setLeafImportError(
        msg.includes("ERR_ENCLAVE_LOCKED")
          ? "Unlock your enclave before importing a leaf provisioning bundle."
          : `Leaf bundle import failed: ${msg}`,
      );
    } finally {
      setLeafImportBusy(false);
    }
  };

  // --- Advanced Import ---
  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await invoke("import_did", { did: importDid, privateKey: importKey });
      await fetchData();
      setImportDid("");
      setImportKey("");
    } catch (err: any) {
      setError(err.toString());
    }
  };

  // --- Global Session Revocation ---
  const handleConfirmRevoke = async () => {
    setRevokeLoading(true);
    setError(null);
    setRevokeSuccessMsg(null);
    try {
      await invoke<string>("revoke_all_sessions");
      setRevokeSuccessMsg("✅ All active web sessions revoked successfully.");
      setShowRevokeModal(false);
    } catch (err: any) {
      setError(`Revocation failed: ${err.toString()}`);
      setShowRevokeModal(false);
    } finally {
      setRevokeLoading(false);
    }
  };

  // --- App Lock & Inactivity Handlers ---
  const handleToggleAppLock = async () => {
    setLockErrorMessage(null);
    setLockStatusMessage(null);
    const current = appPrefs || DEFAULT_USER_PREFERENCES;
    if (current.app_lock_enabled) {
      const updated: UserPreferences = {
        ...current,
        app_lock_enabled: false,
      };
      try {
        await saveUserPreferences(updated);
        setAppPrefs(updated);
        onLockSettingsChange?.(updated);
        setLockStatusMessage("App lock disabled.");
      } catch (err: any) {
        setLockErrorMessage(`Failed to disable app lock: ${err.toString()}`);
      }
    } else {
      if (current.app_lock_pin_hash) {
        const updated: UserPreferences = {
          ...current,
          app_lock_enabled: true,
        };
        try {
          await saveUserPreferences(updated);
          setAppPrefs(updated);
          onLockSettingsChange?.(updated);
          setLockStatusMessage("App lock enabled.");
        } catch (err: any) {
          setLockErrorMessage(`Failed to enable app lock: ${err.toString()}`);
        }
      } else {
        setShowPinModal(true);
      }
    }
  };

  const handleSavePin = async () => {
    setLockErrorMessage(null);
    if (!isValidAppLockPin(newPin)) {
      setLockErrorMessage("PIN must be exactly 6 digits.");
      return;
    }
    if (newPin !== confirmPin) {
      setLockErrorMessage("PINs do not match.");
      return;
    }
    try {
      const pinHash = await sha256Hex(newPin);
      const current = appPrefs || DEFAULT_USER_PREFERENCES;
      const updated: UserPreferences = {
        ...current,
        app_lock_enabled: true,
        app_lock_pin_hash: pinHash,
      };
      await saveUserPreferences(updated);
      setAppPrefs(updated);
      onLockSettingsChange?.(updated);
      setShowPinModal(false);
      setNewPin("");
      setConfirmPin("");
      setLockStatusMessage("PIN set and App Lock enabled.");
    } catch (err: any) {
      setLockErrorMessage(`Failed to save PIN: ${err.toString()}`);
    }
  };

  const handleChangeTimeout = async (minutes: number) => {
    const current = appPrefs || DEFAULT_USER_PREFERENCES;
    const updated: UserPreferences = {
      ...current,
      inactivity_timeout_minutes: minutes,
    };
    try {
      await saveUserPreferences(updated);
      setAppPrefs(updated);
      onLockSettingsChange?.(updated);
    } catch (err: any) {
      setLockErrorMessage(`Failed to update timeout: ${err.toString()}`);
    }
  };

  const handleChangeGracePeriod = async (minutes: number) => {
    const clamped = clampSigningGraceMinutes(minutes);
    const current = appPrefs || DEFAULT_USER_PREFERENCES;
    const updated: UserPreferences = {
      ...current,
      signing_grace_period_minutes: clamped,
    };
    try {
      await saveUserPreferences(updated);
      try {
        localStorage.setItem("iyou_home_signing_grace_period", String(clamped));
      } catch {}
      setAppPrefs(updated);
      onLockSettingsChange?.(updated);
    } catch (err: any) {
      setLockErrorMessage(`Failed to update grace period: ${err.toString()}`);
    }
  };

  const handleToggleSimpleMode = async (enabled: boolean) => {
    const current = appPrefs || DEFAULT_USER_PREFERENCES;
    const updated: UserPreferences = {
      ...current,
      simple_mode: enabled,
    };
    try {
      await saveUserPreferences(updated);
      setAppPrefs(updated);
      onLockSettingsChange?.(updated);
    } catch (err: any) {
      setLockErrorMessage(`Failed to update simple mode: ${err.toString()}`);
    }
  };

  const handleChangeAppearance = async (val: "daylight" | "obsidian") => {
    const current = appPrefs || DEFAULT_USER_PREFERENCES;
    const updated: UserPreferences = {
      ...current,
      appearance: val,
    };
    try {
      await saveUserPreferences(updated);
      setAppPrefs(updated);
      onLockSettingsChange?.(updated);
      document.documentElement.setAttribute("data-theme", val);
    } catch (err: any) {
      setLockErrorMessage(`Failed to update appearance: ${err.toString()}`);
    }
  };

  const handleChangeLockMode = async (mode: "biometric_only" | "passphrase_only" | "biometric_plus_passphrase") => {
    const current = appPrefs || DEFAULT_USER_PREFERENCES;
    const updated: UserPreferences = {
      ...current,
      enclave_lock_mode: mode,
    };
    try {
      await saveUserPreferences(updated);
      setAppPrefs(updated);
      onLockSettingsChange?.(updated);
    } catch (err: any) {
      setLockErrorMessage(`Failed to update lock mode: ${err.toString()}`);
    }
  };

  const handleEnrollBiometrics = async () => {
    setBiometricEnrolling(true);
    setLockErrorMessage(null);
    setLockStatusMessage(null);
    try {
      const success = await invoke<boolean>("verify_biometric_auth", {
        reason: "Enroll Touch ID / Passkey for iyou_home App Lock",
      });
      if (success) {
        const current = appPrefs || DEFAULT_USER_PREFERENCES;
        const updated: UserPreferences = {
          ...current,
          app_lock_prf_hash: "native_biometrics_enrolled",
        };
        await saveUserPreferences(updated);
        setAppPrefs(updated);
        onLockSettingsChange?.(updated);
        setLockStatusMessage("Biometrics enrolled successfully.");
      }
    } catch (err: any) {
      const errMsg = err?.message || String(err);
      if (errMsg.includes("ERR_BIOMETRIC_NOT_ENROLLED") || errMsg.includes("LAErrorBiometryNotEnrolled")) {
        setLockErrorMessage("Biometric enrollment failed: Touch ID is not enrolled on this Mac. Please configure Touch ID in System Settings.");
      } else if (errMsg.includes("ERR_BIOMETRIC_CANCELLED")) {
        setLockErrorMessage("Biometric enrollment was cancelled.");
      } else if (errMsg.includes("ERR_BIOMETRIC_UNAVAILABLE")) {
        setLockErrorMessage("Biometric hardware is unavailable on this device.");
      } else if (errMsg.includes("ERR_BIOMETRIC_LOCKOUT")) {
        setLockErrorMessage("Touch ID is temporarily locked out. Unlock your Mac with your login password and try again.");
      } else {
        setLockErrorMessage(`Biometric enrollment failed: ${errMsg}`);
      }
    } finally {
      setBiometricEnrolling(false);
    }
  };

  const handleRemoveBiometrics = async () => {
    setLockErrorMessage(null);
    const current = appPrefs || DEFAULT_USER_PREFERENCES;
    const updated: UserPreferences = {
      ...current,
      app_lock_prf_hash: null,
    };
    try {
      await saveUserPreferences(updated);
      setAppPrefs(updated);
      onLockSettingsChange?.(updated);
      setLockStatusMessage("Biometrics removed.");
    } catch (err: any) {
      setLockErrorMessage(`Failed to remove biometrics: ${err.toString()}`);
    }
  };

  // --- Updater handlers ---
  const handleUpdatePolicyChange = async (policy: UpdatePolicy) => {
    const next: UpdatePreferences = { ...updatePrefs, policy };
    setUpdatePrefs(next);
    try {
      await invoke("set_update_preferences", { prefs: next });
    } catch (e) {
      console.error("Failed to save update policy:", e);
    }
  };

  const handleReleaseChannelChange = async (release_channel: string) => {
    const next: UpdatePreferences = { ...updatePrefs, release_channel };
    setUpdatePrefs(next);
    try {
      await invoke("set_update_preferences", { prefs: next });
    } catch (e) {
      console.error("Failed to save release channel:", e);
    }
  };

  const handleCheckUpdates = async () => {
    setUpdateChecking(true);
    setUpdateStatusMessage(null);
    try {
      const meta = await invoke<UpdateMetadata | null>("check_for_update_vetting", { force: true });
      if (meta) {
        setVettedUpdate(meta);
        setShowVettingModal(true);
      } else {
        setUpdateStatusMessage("✓ Your sovereign node is up to date.");
        setTimeout(() => setUpdateStatusMessage(null), 4000);
      }
    } catch (err: any) {
      setUpdateStatusMessage(`Check failed: ${err?.toString() || "Network unreachable"}`);
    } finally {
      setUpdateChecking(false);
    }
  };

  const handleExecuteRollback = async () => {
    setRollbackLoading(true);
    setRollbackStatusMessage(null);
    try {
      await invoke("rollback_to_previous_binary");
      setRollbackStatusMessage("✅ Binary rolled back successfully! Please restart iyou_home.");
      setShowRollbackConfirm(false);
    } catch (err: any) {
      setRollbackStatusMessage(`Rollback failed: ${err?.toString()}`);
    } finally {
      setRollbackLoading(false);
    }
  };

  const isPinProtected = Boolean(appPrefs?.app_lock_enabled && appPrefs?.app_lock_pin_hash);
  const seedConfirmValid = seedConfirmText === "REVEAL MY SEED";

  const handleTogglePillar = (id: 1 | 2 | 3) => {
    setExpandedPillars((prev) => {
      if (prev.has(id)) {
        const next = new Set(prev);
        next.delete(id);
        return next;
      } else {
        return new Set([id]);
      }
    });
  };

  return (
    <div className="component-container" data-testid="settings-security-console">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "1.25rem", flexWrap: "wrap", gap: "0.5rem" }}>
        <div>
          <h2 style={{ margin: 0 }}>Identity Vault &amp; Security Console</h2>
          <p className="muted" style={{ margin: "0.25rem 0 0 0", fontSize: "0.85rem" }}>
            Cryptographic identity roots, family delegation, device pairing, and backup redundancy.
          </p>
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: "0.6rem", flexWrap: "wrap" }}>
          {expandedPillars.size === 3 ? (
            <button
              type="button"
              data-testid="collapse-all-pillars-btn"
              onClick={() => setExpandedPillars(new Set())}
              style={{
                padding: "0.35rem 0.75rem",
                borderRadius: "6px",
                background: "var(--surface-subtle)",
                border: "1px solid var(--border-card)",
                color: "var(--text-secondary)",
                fontSize: "0.78rem",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              ▴ Collapse All
            </button>
          ) : (
            <button
              type="button"
              data-testid="expand-all-pillars-btn"
              onClick={() => setExpandedPillars(new Set([1, 2, 3]))}
              style={{
                padding: "0.35rem 0.75rem",
                borderRadius: "6px",
                background: "var(--surface-subtle)",
                border: "1px solid var(--border-card)",
                color: "var(--text-secondary)",
                fontSize: "0.78rem",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              ▾ Expand All
            </button>
          )}
          <div
            className="vault-badge"
            title="Keys are managed securely by the local Rust process"
          >
            Vault Mode Active
          </div>
        </div>
      </div>

      {error && <div className="error-message" style={{ marginBottom: "1rem" }}>{error}</div>}

      {revokeSuccessMsg && (
        <div
          data-testid="revoke-success-msg"
          style={{
            background: "#f0fdf4",
            border: "1px solid #bbf7d0",
            color: "#166534",
            padding: "0.75rem 1rem",
            borderRadius: "6px",
            marginBottom: "1rem",
            fontSize: "0.9rem",
            fontWeight: 500,
          }}
        >
          {revokeSuccessMsg}
        </div>
      )}

      {/* ============================================================ */}
      {/* 3-COLUMN COLLAPSIBLE PILLAR DECK                             */}
      {/* ============================================================ */}
      <div className="vault-pillar-deck">
        {/* Pillar 1 Card */}
        <div
          role="button"
          tabIndex={0}
          aria-expanded={expandedPillars.has(1)}
          data-testid="pillar-family-devices"
          className={`pillar-card ${expandedPillars.has(1) ? "is-expanded" : ""}`}
          onClick={() => handleTogglePillar(1)}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              handleTogglePillar(1);
            }
          }}
        >
          <div>
            <div className="pillar-card-header">
              <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
                <span style={{ fontSize: "1.25rem" }}>👨‍👩‍👧‍👦</span>
                <span className="pillar-card-badge">Pillar 1</span>
              </div>
              <span className="pillar-card-status-pill">
                {simpleMode
                  ? pairedCount > 0 || dependentsCount > 0
                    ? `${pairedCount} Connected · ${dependentsCount} Family`
                    : "Ready to Connect"
                  : `${pairedCount} Devices · ${dependentsCount} Dependents`}
              </span>
            </div>

            <h3 className="pillar-card-title">
              {simpleMode ? "Family & Connected Devices" : "Family & Companion Devices"}
            </h3>
            <p className="pillar-card-summary">
              {simpleMode
                ? "Connect your mobile phone and manage family member accounts safely."
                : "Supervised child identities, device pairing, and Shamir escrow pods."}
            </p>

            <ul className="pillar-card-bullets">
              {simpleMode ? (
                <>
                  <li>• Connect mobile phone</li>
                  <li>• Family member cards</li>
                  <li>• Backup family recovery keys</li>
                </>
              ) : (
                <>
                  <li>• Companion mobile pairing & offline envelopes</li>
                  <li>• Supervised child profiles & provisioning</li>
                  <li>• RFC-005 edge child pods & graduation</li>
                </>
              )}
            </ul>
          </div>

          <div className="pillar-card-footer">
            {expandedPillars.has(1) ? "Expanded ▴" : "Expand ▾"}
          </div>
        </div>

        {/* Pillar 2 Card */}
        <div
          role="button"
          tabIndex={0}
          aria-expanded={expandedPillars.has(2)}
          data-testid="pillar-enclave-security"
          className={`pillar-card ${expandedPillars.has(2) ? "is-expanded" : ""}`}
          onClick={() => handleTogglePillar(2)}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              handleTogglePillar(2);
            }
          }}
        >
          <div>
            <div className="pillar-card-header">
              <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
                <span style={{ fontSize: "1.25rem" }}>🔐</span>
                <span className="pillar-card-badge">Pillar 2</span>
              </div>
              <span className="pillar-card-status-pill">
                {simpleMode
                  ? appPrefs?.app_lock_enabled
                    ? "🔒 Protected"
                    : "🔓 Unprotected"
                  : appPrefs?.app_lock_enabled
                    ? `🔒 Active · ${
                        appPrefs.enclave_lock_mode === "biometric_plus_passphrase"
                          ? "2FA"
                          : appPrefs.enclave_lock_mode === "passphrase_only"
                            ? "PIN"
                            : "Biometric"
                      }`
                    : "🔓 Lock Off"}
              </span>
            </div>

            <h3 className="pillar-card-title">
              {simpleMode ? "Safe Security & Passwords" : "Enclave Security & Access"}
            </h3>
            <p className="pillar-card-summary">
              {simpleMode
                ? "Protect your app with a PIN, biometrics, and emergency log-out."
                : "Hardened anti-coercion guards, biometrics, master seed, and session kill-switch."}
            </p>

            <ul className="pillar-card-bullets">
              {simpleMode ? (
                <>
                  <li>• Lock app when inactive (PIN/Fingerprint)</li>
                  <li>• View emergency master recovery phrase</li>
                  <li>• Sign out of all other devices</li>
                </>
              ) : (
                <>
                  <li>• App lock, timeout & anti-coercion 2FA</li>
                  <li>• Master root seed PIN reveal ceremony</li>
                  <li>• Global session revocation kill-switch</li>
                </>
              )}
            </ul>
          </div>

          <div className="pillar-card-footer">
            {expandedPillars.has(2) ? "Expanded ▴" : "Expand ▾"}
          </div>
        </div>

        {/* Pillar 3 Card */}
        <div
          role="button"
          tabIndex={0}
          aria-expanded={expandedPillars.has(3)}
          data-testid="pillar-redundancy-updates"
          className={`pillar-card ${expandedPillars.has(3) ? "is-expanded" : ""}`}
          onClick={() => handleTogglePillar(3)}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              handleTogglePillar(3);
            }
          }}
        >
          <div>
            <div className="pillar-card-header">
              <div style={{ display: "flex", alignItems: "center", gap: "0.45rem" }}>
                <span style={{ fontSize: "1.25rem" }}>🛡️</span>
                <span className="pillar-card-badge">Pillar 3</span>
              </div>
              <span className="pillar-card-status-pill">
                {simpleMode
                  ? vettedUpdate
                    ? "Update Available"
                    : "✓ Up to Date"
                  : `${
                      updatePrefs.policy === "locked"
                        ? "Air-Gapped"
                        : updatePrefs.policy === "auto"
                          ? "Auto"
                          : "Manual"
                    } · ${updatePrefs.release_channel === "beta" ? "Beta" : "Stable"}`}
              </span>
            </div>

            <h3 className="pillar-card-title">
              {simpleMode ? "Backups, Updates & Safety" : "Redundancy, Storage & Updates"}
            </h3>
            <p className="pillar-card-summary">
              {simpleMode
                ? "Save your data to an encrypted file, check for updates, and restore."
                : "Sovereign offline backup archives, cryptographic update vetting, and binary rollback."}
            </p>

            <ul className="pillar-card-bullets">
              {simpleMode ? (
                <>
                  <li>• Download encrypted backup copy</li>
                  <li>• Check for safe software updates</li>
                  <li>• Emergency rollback to previous version</li>
                </>
              ) : (
                <>
                  <li>• Encrypted .iyoubackup export & restore</li>
                  <li>• Manual/Auto signed release vetting</li>
                  <li>• One-click binary rollback snapshot</li>
                </>
              )}
            </ul>
          </div>

          <div className="pillar-card-footer">
            {expandedPillars.has(3) ? "Expanded ▴" : "Expand ▾"}
          </div>
        </div>
      </div>

      {/* ============================================================ */}
      {/* PILLAR 1 EXPANDED DRAWER                                     */}
      {/* ============================================================ */}
      {expandedPillars.has(1) && (
        <div className="pillar-expanded-drawer settings-pillar pillar-family" data-testid="pillar-1-drawer">
          <div className="pillar-drawer-header">
            <div className="pillar-drawer-title-group">
              <span style={{ fontSize: "1.3rem" }}>👨‍👩‍👧‍👦</span>
              <h3 className="pillar-drawer-title">
                {simpleMode ? "Family & Connected Devices" : "Pillar 1: Family & Companion Devices"}
              </h3>
              <span className="settings-pillar-badge">Pillar 1</span>
            </div>
            <button
              type="button"
              className="pillar-drawer-collapse-btn"
              onClick={() => handleTogglePillar(1)}
            >
              Collapse ▴
            </button>
          </div>
          <p className="muted" style={{ fontSize: "0.83rem", margin: "0 0 1.25rem 0" }}>
            {simpleMode
              ? "Supervised family profiles, device setup, and companion phone pairing."
              : "Supervised child profiles, device provisioning, and companion mobile pairing derived from your family sovereign root."}
          </p>

          {/* Companion Mobile Pairing */}
          <div style={{ marginBottom: "1.25rem" }}>
            <DevicePairing />
          </div>

          {/* Family Dependents */}
          <div>
            <DependentsManager />
          </div>

          {/* Child Device / Graduated Leaf Bundle Provisioning Import */}
          <div
            style={{
              marginTop: "1rem",
              paddingTop: "0.85rem",
              borderTop: "1px solid var(--border-card)",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: "0.75rem",
            }}
          >
            <div>
              <div style={{ fontWeight: 600, fontSize: "0.86rem", color: "var(--text-primary)" }}>
                🌱 Child Device / Graduated Leaf Bundle Setup
              </div>
              <div style={{ fontSize: "0.78rem", color: "var(--text-muted)", marginTop: "0.15rem" }}>
                Import a leaf provisioning or Stage 3 graduation bundle JSON to set up this device with an independent root seed.
              </div>
            </div>
            <button
              type="button"
              data-testid="keys-import-leaf-bundle-btn"
              onClick={() => {
                setLeafImportError(null);
                setShowLeafImportModal(true);
              }}
              className="btn-secondary font-medium rounded-lg transition-colors"
              style={{
                fontSize: "0.8rem",
                padding: "0.4rem 0.85rem",
                border: "1px solid var(--border-card)",
                background: "var(--surface-subtle)",
                color: "var(--text-primary)",
                cursor: "pointer",
              }}
            >
              Import Leaf Provisioning Bundle
            </button>
          </div>
          {leafImportStatus && (
            <div
              data-testid="keys-import-leaf-status"
              style={{
                marginTop: "0.65rem",
                padding: "0.5rem 0.75rem",
                borderRadius: "6px",
                background: "rgba(16, 185, 129, 0.12)",
                border: "1px solid rgba(16, 185, 129, 0.35)",
                color: "var(--status-unlocked, #10b981)",
                fontSize: "0.8rem",
                fontWeight: 600,
              }}
            >
              {leafImportStatus}
            </div>
          )}

          {/* Collapsible RFC-005 Edge Child Pods */}
          <details style={{ marginTop: "1rem", paddingTop: "0.75rem", borderTop: "1px solid var(--border-card)" }}>
            <summary style={{ cursor: "pointer", fontSize: "0.85rem", fontWeight: 600, color: "var(--text-secondary)", userSelect: "none" }}>
              {"\uD83D\uDD17"} Edge Child Pods &amp; Shamir Escrow (RFC-005)
              <InfoTooltip
                label="Shamir Edge Pods (RFC-005)"
                align="left"
                content="Splits a supervised child pod's recovery seed into 3 Shamir shares (2-of-3 threshold): one held in your enclave, one on the satellite, and one on an offline cold sheet for safe recovery and age-18 graduation."
              />
            </summary>
            <div style={{ marginTop: "0.75rem" }}>
              <FamilyEnclave />
            </div>
          </details>
        </div>
      )}

      {/* ============================================================ */}
      {/* PILLAR 2: ENCLAVE SECURITY & ACCESS                          */}
      {/* ============================================================ */}
      {expandedPillars.has(2) && (
        <div className="pillar-expanded-drawer settings-pillar pillar-security" data-testid="pillar-2-drawer">
          <div className="pillar-drawer-header">
            <div className="pillar-drawer-title-group">
              <span style={{ fontSize: "1.3rem" }}>{"\uD83D\uDD10"}</span>
              <h3 className="pillar-drawer-title">
                {simpleMode ? "Safe Security & Passwords" : "Pillar 2: Enclave Security & Access"}
              </h3>
              <span className="settings-pillar-badge">Pillar 2</span>
            </div>
            <button
              type="button"
              className="pillar-drawer-collapse-btn"
              onClick={() => handleTogglePillar(2)}
            >
              Collapse ▴
            </button>
          </div>
          <p className="muted" style={{ fontSize: "0.83rem", margin: "0 0 1.25rem 0" }}>
            {simpleMode
              ? "Protect your app with a PIN, biometrics, emergency master recovery phrase, and session kill-switch."
              : "Hardened authentication guards, biometrics, master seed isolation, and global session revocation."}
          </p>

        {/* App Lock & Inactivity Guard */}
        <div className="section" style={{ background: "var(--surface-card)", border: "1px solid var(--border-card)", borderRadius: "8px", padding: "1.15rem", marginBottom: "1rem" }}>
          <h3 style={{ margin: "0 0 0.4rem 0" }}>{"\uD83D\uDD12"} App Lock &amp; Inactivity Guard</h3>
          <p className="muted" style={{ fontSize: "0.82rem", margin: "0 0 0.85rem 0" }}>
            Require authentication to access iyou_home and automatically lock when inactive.
          </p>

          <div style={{ display: "flex", alignItems: "center", gap: "1rem", marginBottom: "0.75rem", flexWrap: "wrap" }}>
            <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", cursor: "pointer", fontWeight: 600, fontSize: "0.88rem" }}>
              <input
                type="checkbox"
                checked={appPrefs?.app_lock_enabled ?? false}
                onChange={handleToggleAppLock}
              />
              Enable App Lock
            </label>

            {appPrefs?.app_lock_enabled && (
              <button
                type="button"
                onClick={() => {
                  setLockErrorMessage(null);
                  setShowPinModal(true);
                }}
                style={{
                  fontSize: "0.82rem",
                  padding: "0.35rem 0.75rem",
                  background: "var(--surface-subtle)",
                  border: "1px solid var(--border-card)",
                  color: "var(--text-primary)",
                  borderRadius: "6px",
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                {appPrefs?.app_lock_pin_hash ? "Change PIN" : "Set 6-Digit PIN"}
              </button>
            )}
          </div>

          {appPrefs?.app_lock_enabled && (
            <div style={{ marginTop: "0.75rem", display: "flex", flexDirection: "column", gap: "0.75rem" }}>
              <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", flexWrap: "wrap" }}>
                <label style={{ fontSize: "0.85rem", fontWeight: 500 }}>Auto-lock timeout:</label>
                <select
                  value={appPrefs.inactivity_timeout_minutes}
                  onChange={(e) => handleChangeTimeout(Number(e.target.value))}
                  style={{
                    padding: "0.35rem 0.6rem",
                    borderRadius: "6px",
                    border: "1px solid var(--border-card)",
                    background: "var(--surface-sunken)",
                    color: "var(--text-primary)",
                    fontSize: "0.85rem",
                  }}
                >
                  {INACTIVITY_TIMEOUT_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              {/* Anti-Coercion Mode Segmented Pill */}
              <div style={{ marginTop: "0.5rem" }}>
                <label style={{ fontSize: "0.85rem", fontWeight: 600, display: "inline-flex", alignItems: "center", marginBottom: "0.4rem" }}>
                  Anti-Coercion Unlock Mode:
                  <InfoTooltip
                    label="Anti-Coercion Unlock Mode"
                    align="left"
                    content="Biometric Only offers the fastest daily unlock. PIN / Passphrase blocks forced biometric unlocks under coercion. 2FA (Bio + PIN) requires both biometrics and your PIN sequentially."
                  />
                </label>
                <EnclaveSegmentedPill
                  ariaLabel="Anti-coercion lock mode"
                  options={[
                    { value: "biometric_only", label: "Biometric Only" },
                    { value: "passphrase_only", label: "PIN / Passphrase" },
                    { value: "biometric_plus_passphrase", label: "2FA (Bio + PIN)" },
                  ]}
                  value={(appPrefs.enclave_lock_mode as any) || "biometric_only"}
                  onChange={(v) => handleChangeLockMode(v as any)}
                  size="sm"
                />
              </div>

              <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", marginTop: "0.25rem", flexWrap: "wrap" }}>
                {appPrefs.app_lock_prf_hash ? (
                  <>
                    <span style={{ fontSize: "0.82rem", color: "#16a34a", fontWeight: 600 }}>
                      {"\u2713"} Biometrics / Passkey enrolled
                    </span>
                    <button
                      type="button"
                      onClick={handleRemoveBiometrics}
                      style={{
                        fontSize: "0.8rem",
                        padding: "0.25rem 0.6rem",
                        background: "rgba(239, 68, 68, 0.12)",
                        border: "1px solid rgba(239, 68, 68, 0.35)",
                        color: "var(--status-danger)",
                        borderRadius: "6px",
                        fontWeight: 600,
                        cursor: "pointer",
                      }}
                    >
                      Remove Biometrics
                    </button>
                  </>
                ) : (
                  <button
                    type="button"
                    onClick={handleEnrollBiometrics}
                    disabled={biometricEnrolling}
                    style={{
                      fontSize: "0.82rem",
                      padding: "0.35rem 0.75rem",
                      background: "var(--surface-subtle)",
                      border: "1px solid var(--border-card)",
                      color: "var(--text-primary)",
                      borderRadius: "6px",
                      fontWeight: 600,
                      cursor: biometricEnrolling ? "not-allowed" : "pointer",
                      opacity: biometricEnrolling ? 0.6 : 1,
                    }}
                  >
                    {biometricEnrolling ? "Enrolling…" : "\uD83D\uDC64 Enroll Biometrics / Passkey"}
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Signing Grace Window (opt-in, in-memory, Rust-enforced) */}
          <div style={{ marginTop: "0.9rem", paddingTop: "0.75rem", borderTop: "1px solid var(--border-card)" }}>
            <label style={{ fontSize: "0.85rem", fontWeight: 600, display: "inline-flex", alignItems: "center", marginBottom: "0.4rem" }}>
              Signing Grace Window:
              <InfoTooltip
                label="Signing Grace Window"
                align="left"
                content="Opt-in in-memory grace window after enclave unlock. Auto-approves only routine requests from trusted https://*.iyou.me origins. High-risk actions (governance votes, credentials, backups, key exports, non-iyou.me origins) always require explicit confirmation. Cleared immediately on lock, sleep, or exit."
              />
            </label>
            <EnclaveSegmentedPill
              ariaLabel="Signing session grace window pill"
              options={[
                { value: 0, label: "Always Prompt" },
                { value: 15, label: "15m" },
                { value: 30, label: "30m" },
                { value: 60, label: "60m" },
              ]}
              value={clampSigningGraceMinutes(appPrefs?.signing_grace_period_minutes)}
              onChange={(v) => handleChangeGracePeriod(Number(v))}
              size="sm"
            />
            <p
              data-testid="grace-window-helper-text"
              className="muted"
              style={{ fontSize: "0.76rem", margin: "0.45rem 0 0 0", lineHeight: 1.45 }}
            >
              Auto-sign applies only to routine requests from trusted{" "}
              <code>https://*.iyou.me</code> origins after unlock and clears automatically on
              lock, sleep, or exit. Governance votes, credentials, and other origins always
              require explicit confirmation.
            </p>
          </div>

          {/* Simple Mode Toggle & Workstation Appearance */}
          <div style={{ marginTop: "1rem", paddingTop: "0.75rem", borderTop: "1px solid var(--border-card)" }}>
            <label style={{ display: "flex", alignItems: "center", gap: "0.5rem", cursor: "pointer", fontWeight: 600, fontSize: "0.85rem", color: "var(--text-primary)" }}>
              <input
                type="checkbox"
                checked={simpleMode}
                onChange={(e) => {
                  const val = e.target.checked;
                  setSimpleMode(val);
                  void handleToggleSimpleMode(val);
                }}
              />
              Accessible Simple Mode (hide raw hex &amp; complex derivation paths)
            </label>

            {/* Workstation Appearance */}
            <div style={{ marginTop: "0.75rem" }}>
              <label style={{ fontSize: "0.85rem", fontWeight: 600, display: "block", marginBottom: "0.4rem", color: "var(--text-primary)" }}>
                Workstation Appearance:
              </label>
              <EnclaveSegmentedPill
                ariaLabel="Workstation Appearance"
                options={[
                  { value: "daylight", label: "☀️ Daylight" },
                  { value: "obsidian", label: "🌙 Obsidian Dark (Default)" },
                ]}
                value={(appPrefs?.appearance as any) || "daylight"}
                onChange={(v) => handleChangeAppearance(v as any)}
                size="sm"
              />
            </div>
          </div>

          {lockStatusMessage && (
            <p style={{ fontSize: "0.82rem", color: "#16a34a", marginTop: "0.5rem", marginBottom: 0 }}>
              {lockStatusMessage}
            </p>
          )}
          {lockErrorMessage && (
            <p style={{ fontSize: "0.82rem", color: "#dc2626", marginTop: "0.5rem", marginBottom: 0 }}>
              {lockErrorMessage}
            </p>
          )}
        </div>

        {/* Master Seed Reveal (Hardened) */}
        <div className="section" style={{ background: "var(--surface-card)", border: "1px solid var(--border-card)", borderRadius: "8px", padding: "1.15rem", marginBottom: "1rem" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
            <div>
              <h3 style={{ margin: "0 0 0.35rem 0", display: "inline-flex", alignItems: "center" }}>
                <span>{"\uD83D\uDD11"} Master Root Seed</span>
                <InfoTooltip
                  label="Master Root Seed"
                  align="left"
                  content="All Ed25519 DIDs and secp256k1 Nostr keys derive deterministically from this single 32-byte root seed. It stays air-gapped inside your enclave—never share it or paste it into any website."
                />
              </h3>
              <p className="muted" style={{ margin: 0, fontSize: "0.82rem" }}>
                Your 64-character hex master seed is the cryptographic root of all personas. Protected behind PIN challenge.
              </p>
            </div>
            <button
              type="button"
              data-testid="reveal-master-seed-btn"
              onClick={openSeedModal}
              className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
              style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
            >
              {"\uD83D\uDD11"} Reveal Master Seed
            </button>
          </div>
        </div>

        {/* Active Web Sessions Kill-Switch Card */}
        <div
          className="section"
          style={{
            border: "1px solid rgba(245, 158, 11, 0.35)",
            background: "rgba(245, 158, 11, 0.08)",
            borderRadius: "8px",
            padding: "1.15rem",
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem" }}>
            <div>
              <h3 style={{ color: "var(--status-locked)", margin: "0 0 0.35rem 0" }}>{"\uD83D\uDED1"} Active Web Sessions</h3>
              <p style={{ color: "var(--text-secondary)", margin: 0, fontSize: "0.82rem", lineHeight: "1.4" }}>
                Kill all active logins across satellite web apps (iyou_wun, iyou_poly) immediately.
              </p>
            </div>
            <button
              type="button"
              data-testid="kill-switch-btn"
              onClick={() => {
                setError(null);
                setRevokeSuccessMsg(null);
                setShowRevokeModal(true);
              }}
              className="btn-destructive bg-rose-50 hover:bg-rose-100 dark:bg-rose-950/30 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-900 font-medium rounded-lg transition-colors"
              style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
            >
              {"\uD83D\uDED1"} Revoke All Web Sessions
            </button>
          </div>
        </div>
      </div>
      )}

      {/* ============================================================ */}
      {/* PILLAR 3: REDUNDANCY, STORAGE & UPDATES                      */}
      {/* ============================================================ */}
      {expandedPillars.has(3) && (
        <div className="pillar-expanded-drawer settings-pillar pillar-redundancy" data-testid="pillar-3-drawer">
          <div className="pillar-drawer-header">
            <div className="pillar-drawer-title-group">
              <span style={{ fontSize: "1.3rem" }}>{"\uD83D\uDEE1\uFE0F"}</span>
              <h3 className="pillar-drawer-title">
                {simpleMode ? "Backups, Updates & Safety" : "Pillar 3: Redundancy, Storage & Updates"}
              </h3>
              <span className="settings-pillar-badge">Pillar 3</span>
            </div>
            <button
              type="button"
              className="pillar-drawer-collapse-btn"
              onClick={() => handleTogglePillar(3)}
            >
              Collapse ▴
            </button>
          </div>
          <p className="muted" style={{ fontSize: "0.83rem", margin: "0 0 1.25rem 0" }}>
            {simpleMode
              ? "Save your data to an encrypted file, check for updates, and emergency rollback."
              : "Sovereign offline backup archives, cryptographic software update verification, and fail-safe recovery."}
          </p>

        {/* Unified Sovereign Backup Card */}
        <div className="section" style={{ background: "var(--surface-card)", border: "1px solid var(--border-card)", borderRadius: "8px", padding: "1.25rem", marginBottom: "1rem" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.75rem", marginBottom: "0.85rem" }}>
            <div>
              <h3 style={{ margin: "0 0 0.35rem 0", display: "inline-flex", alignItems: "center" }}>
                <span>{"\uD83D\uDEE1\uFE0F"} Sovereign Data Redundancy &amp; Backup</span>
                <InfoTooltip
                  label="Sovereign Data Redundancy & Backup"
                  align="left"
                  content="Creates a password-encrypted AES-256-GCM .iyoubackup archive containing your vault keys, contacts, paired devices, preferences, and local ledgers for offline disaster recovery."
                />
              </h3>
              <p className="muted" style={{ margin: 0, fontSize: "0.82rem" }}>
                Export or restore encrypted <code>.iyoubackup</code> archives of your vault, contacts, and preferences.
              </p>
            </div>
            <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap" }}>
              <button
                type="button"
                data-testid="export-backup-btn"
                onClick={handleExportBackup}
                className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
              >
                {"\uD83D\uDCE6"} Export Encrypted Backup (.iyoubackup)
              </button>
              <button
                type="button"
                data-testid="restore-backup-btn"
                onClick={handleRestoreBackup}
                className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
              >
                {"\uD83D\uDCE5"} Restore from .iyoubackup
              </button>
            </div>
          </div>

          {/* Collapsible 3-Guarantees Checklist */}
          <details
            data-testid="redundancy-guarantees-details"
            style={{
              marginTop: "0.75rem",
              background: "var(--surface-subtle)",
              border: "1px solid var(--border-card)",
              borderRadius: "6px",
              padding: "0.6rem 0.85rem",
            }}
          >
            <summary style={{ cursor: "pointer", fontSize: "0.82rem", fontWeight: 600, color: "var(--text-secondary)", userSelect: "none" }}>
              {"\uD83D\uDEE1\uFE0F"} View 3-Path Sovereign Redundancy Guarantees
            </summary>
            <ul
              style={{
                margin: "0.6rem 0 0.2rem 0",
                paddingLeft: "1.25rem",
                fontSize: "0.8rem",
                color: "var(--text-secondary)",
                lineHeight: "1.6",
              }}
            >
              <li>
                <strong>Self-Contained SQLite &amp; Local Encrypted Archive:</strong> Create password-encrypted <code>.iyoubackup</code> snapshots stored safely on local disk or USB drive.
              </li>
              <li>
                <strong>XChaCha20-Poly1305 / AES-256 Passphrase Encryption:</strong> Sovereign end-to-end encryption securing your credentials, contacts, and personal preferences against unauthorized access.
              </li>
              <li>
                <strong>Lossless Multi-Device Portability:</strong> Mirror media blobs to your personal Blossom store (<code>:9002</code>) and sync tamper-evident state across decentralized Nostr relays (<code>:9003</code>).
              </li>
            </ul>
          </details>
        </div>

        {/* Software Updates & Verification */}
        <div className="section" style={{ background: "var(--surface-card)", border: "1px solid var(--border-card)", borderRadius: "8px", padding: "1.25rem", marginBottom: "1rem" }}>
          <h3 style={{ margin: "0 0 0.35rem 0" }}>Software Updates &amp; Verification</h3>
          <p className="muted" style={{ marginBottom: "0.85rem", fontSize: "0.82rem" }}>
            Control remote update polling and cryptographically inspect release binaries before execution.
          </p>

          <div style={{ display: "flex", flexDirection: "column", gap: "0.6rem", marginBottom: "1rem" }}>
            <label style={{ display: "flex", alignItems: "flex-start", gap: "0.6rem", cursor: "pointer" }}>
              <input
                type="radio"
                name="update_policy"
                value="locked"
                checked={updatePrefs.policy === "locked"}
                onChange={() => handleUpdatePolicyChange("locked")}
                style={{ marginTop: "0.2rem" }}
              />
              <div>
                <div style={{ fontWeight: 600, fontSize: "0.88rem", color: "var(--text-primary)" }}>
                  🔒 Air-Gapped / Locked
                </div>
                <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)" }}>
                  Zero network polling. Disables all remote version checks and auto-update triggers.
                </div>
              </div>
            </label>

            <label style={{ display: "flex", alignItems: "flex-start", gap: "0.6rem", cursor: "pointer" }}>
              <input
                type="radio"
                name="update_policy"
                value="manual"
                checked={updatePrefs.policy === "manual"}
                onChange={() => handleUpdatePolicyChange("manual")}
                style={{ marginTop: "0.2rem" }}
              />
              <div>
                <div style={{ fontWeight: 600, fontSize: "0.88rem", color: "var(--text-primary)" }}>
                  👁️ Manual Review (Recommended)
                </div>
                <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)" }}>
                  Poll on demand or surface subtle notifications; require manual cryptographic signature inspection before applying.
                </div>
              </div>
            </label>

            <label style={{ display: "flex", alignItems: "flex-start", gap: "0.6rem", cursor: "pointer" }}>
              <input
                type="radio"
                name="update_policy"
                value="auto"
                checked={updatePrefs.policy === "auto"}
                onChange={() => handleUpdatePolicyChange("auto")}
                style={{ marginTop: "0.2rem" }}
              />
              <div>
                <div style={{ fontWeight: 600, fontSize: "0.88rem", color: "var(--text-primary)" }}>
                  ⚡ Automatic
                </div>
                <div style={{ fontSize: "0.78rem", color: "var(--text-secondary)" }}>
                  Download verified updates in background and prompt to restart.
                </div>
              </div>
            </label>
          </div>

          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "0.75rem" }}>
            <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
              <span style={{ fontSize: "0.82rem", color: "var(--text-secondary)", fontWeight: 600 }}>Release Channel:</span>
              <select
                value={updatePrefs.release_channel}
                onChange={(e) => handleReleaseChannelChange(e.target.value)}
                style={{
                  fontSize: "0.82rem",
                  padding: "0.25rem 0.6rem",
                  borderRadius: "6px",
                  border: "1px solid var(--border-card)",
                  background: "var(--surface-sunken)",
                  color: "var(--text-primary)",
                }}
              >
                <option value="stable">Stable (Verified)</option>
                <option value="beta">Beta (Preview)</option>
              </select>
            </div>

            <button
              type="button"
              data-testid="check-updates-btn"
              onClick={handleCheckUpdates}
              disabled={updateChecking}
              className="btn-primary bg-violet-600 hover:bg-violet-700 text-white font-medium rounded-lg shadow-sm transition-colors"
              style={{
                fontSize: "0.82rem",
                padding: "0.45rem 1rem",
                cursor: updateChecking ? "not-allowed" : "pointer",
              }}
            >
              {updateChecking ? "Checking Manifest…" : "🔄 Check for Updates Now"}
            </button>
          </div>

          {updateStatusMessage && (
            <div
              style={{
                marginTop: "0.75rem",
                fontSize: "0.82rem",
                fontWeight: 600,
                color: updateStatusMessage.startsWith("✓") ? "#16a34a" : "#dc2626",
              }}
            >
              {updateStatusMessage}
            </div>
          )}
        </div>

        {/* Danger Zone: Wipe & Reset + Binary Rollback */}
        <details
          data-testid="danger-zone-details"
          style={{
            marginTop: "1.25rem",
            border: "1px solid rgba(220, 38, 38, 0.35)",
            borderRadius: "8px",
            padding: "1rem",
            background: "rgba(220, 38, 38, 0.04)",
          }}
        >
          <summary
            style={{
              cursor: "pointer",
              fontWeight: 600,
              fontSize: "0.85rem",
              color: "#dc2626",
              userSelect: "none",
            }}
          >
            ⚠️ Danger Zone: Factory Reset &amp; Binary Rollback
          </summary>
          <div
            style={{
              marginTop: "0.75rem",
              fontSize: "0.82rem",
              color: "var(--color-text-secondary, #64748b)",
            }}
          >
            <p style={{ margin: "0 0 0.75rem 0", lineHeight: "1.5" }}>
              Factory wiping your vault permanently destroys all local persona keys, contacts, and credentials and returns iyou_home to the initial setup screen, where you can create a new identity or import from iyou_mobile or an encrypted .iyoubackup archive.
            </p>
            <button
              type="button"
              data-testid="regenerate-vault-btn"
              onClick={handleOpenWipeModal}
              disabled={isGenerating}
              className="btn-destructive bg-rose-50 hover:bg-rose-100 dark:bg-rose-950/30 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-900 font-medium rounded-lg transition-colors"
              style={{
                fontSize: "0.8rem",
                padding: "0.4rem 0.85rem",
              }}
            >
              {isGenerating ? "Wiping Vault..." : "Factory Wipe Vault"}
            </button>
            {wipeStatusMsg && (
              <div
                data-testid="wipe-vault-status"
                style={{
                  marginTop: "0.65rem",
                  padding: "0.5rem 0.75rem",
                  borderRadius: "6px",
                  background: "rgba(16, 185, 129, 0.12)",
                  border: "1px solid rgba(16, 185, 129, 0.35)",
                  color: "var(--status-unlocked, #10b981)",
                  fontSize: "0.8rem",
                  fontWeight: 600,
                }}
              >
                {wipeStatusMsg}
              </div>
            )}

            {/* Binary Rollback Section */}
            <div style={{ marginTop: "1rem", paddingTop: "0.75rem", borderTop: "1px solid rgba(220, 38, 38, 0.2)" }}>
              <div style={{ fontWeight: 600, fontSize: "0.85rem", color: "#991b1b", marginBottom: "0.3rem" }}>
                One-Click Binary Rollback
              </div>
              <p style={{ margin: "0 0 0.6rem 0", lineHeight: "1.4", fontSize: "0.8rem" }}>
                {hasRollback
                  ? "A staged snapshot of your prior binary exists (bin/iyou-home.previous). If a newly installed version exhibits faults, you can immediately revert to the previous executable."
                  : "No previous binary snapshot found on disk. Rollback snapshots are automatically staged during updates."}
              </p>
              <button
                type="button"
                data-testid="rollback-btn"
                onClick={() => setShowRollbackConfirm(true)}
                disabled={!hasRollback || rollbackLoading}
                className="btn-destructive bg-rose-50 hover:bg-rose-100 dark:bg-rose-950/30 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-900 font-medium rounded-lg transition-colors"
                style={{
                  fontSize: "0.8rem",
                  padding: "0.4rem 0.85rem",
                  cursor: hasRollback ? "pointer" : "not-allowed",
                  opacity: hasRollback ? 1 : 0.6,
                }}
              >
                {rollbackLoading ? "Restoring Previous Binary…" : "⏪ Rollback to Previous Version"}
              </button>
              {rollbackStatusMessage && (
                <p style={{ marginTop: "0.5rem", fontSize: "0.82rem", color: "#16a34a", fontWeight: 600 }}>
                  {rollbackStatusMessage}
                </p>
              )}
            </div>

            {/* Advanced / Legacy Import */}
            <div style={{ marginTop: "1rem", paddingTop: "0.75rem", borderTop: "1px solid rgba(220, 38, 38, 0.2)" }}>
              <details>
                <summary style={{ cursor: "pointer", fontWeight: 600, fontSize: "0.82rem", color: "var(--color-text-secondary, #64748b)" }}>
                  Advanced / Legacy Key Import
                </summary>
                <form onSubmit={handleImport} style={{ marginTop: "0.75rem" }}>
                  <div className="form-group" style={{ marginBottom: "0.6rem" }}>
                    <label style={{ fontSize: "0.78rem" }}>DID</label>
                    <input
                      type="text"
                      value={importDid}
                      onChange={(e) => setImportDid(e.target.value)}
                      placeholder="did:key:..."
                      required
                      style={{ fontSize: "0.8rem" }}
                    />
                  </div>
                  <div className="form-group" style={{ marginBottom: "0.6rem" }}>
                    <label style={{ fontSize: "0.78rem" }}>Private Key (Base58)</label>
                    <input
                      type="password"
                      value={importKey}
                      onChange={(e) => setImportKey(e.target.value)}
                      placeholder="Base58 encoded seed"
                      required
                      style={{ fontSize: "0.8rem" }}
                    />
                  </div>
                  <button type="submit" className="btn-secondary" style={{ fontSize: "0.8rem", padding: "0.35rem 0.75rem" }}>
                    Import Key
                  </button>
                </form>
              </details>
            </div>
          </div>
        </details>
      </div>
      )}

      {/* ========== Hardened Master Seed Reveal Modal ========== */}
      {showSeedModal && (
        <div className="modal-overlay" data-testid="seed-reveal-modal" onClick={closeSeedModal}>
          <div
            className="modal-content"
            onClick={(e) => e.stopPropagation()}
            style={{ maxWidth: "520px" }}
          >
            <h3>Master Seed Reveal</h3>

            <div
              style={{
                background: "#fef3c7",
                border: "1px solid #fbbf24",
                borderRadius: "8px",
                padding: "0.75rem 1rem",
                marginBottom: "1rem",
                fontSize: "0.88rem",
                color: "#92400e",
              }}
            >
              <strong>Security Warning:</strong> Never share your master root seed. Anyone with this hex phrase has irrevocable, lifetime ownership of your primary persona and all derived family keys.
            </div>

            {revealedSeed ? (
              <div data-testid="seed-revealed-view">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.4rem" }}>
                  <label style={{ fontSize: "0.82rem", fontWeight: 600, color: "var(--color-text-secondary, #475569)" }}>
                    64-Character Master Seed (Hex):
                  </label>
                  <span
                    data-testid="seed-timer-countdown"
                    style={{ fontSize: "0.75rem", color: "#d97706", fontWeight: 600 }}
                  >
                    ⏱️ Auto-hides in {seedRemainingSeconds}s
                  </span>
                </div>
                <pre
                  data-testid="revealed-seed-text"
                  style={{
                    background: "#1e1b4b",
                    color: "#c7d2fe",
                    padding: "1rem",
                    borderRadius: "8px",
                    fontSize: "0.82rem",
                    fontFamily: "monospace",
                    wordBreak: "break-all",
                    lineHeight: "1.6",
                    marginBottom: "0.75rem",
                  }}
                >
                  {revealedSeed}
                </pre>
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "1rem" }}>
                  <button
                    type="button"
                    data-testid="copy-master-seed"
                    onClick={handleCopyMasterSeed}
                    className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                    style={{ fontSize: "0.85rem", padding: "0.45rem 0.95rem", display: "flex", alignItems: "center", gap: "0.35rem" }}
                  >
                    <span>{seedCopied ? "\u2713" : "\uD83D\uDCCB"}</span>
                    {seedCopied ? "Copied!" : "Copy Seed"}
                  </button>
                  <button
                    type="button"
                    data-testid="close-seed-modal"
                    onClick={closeSeedModal}
                    className="btn-primary bg-violet-600 hover:bg-violet-700 text-white font-medium rounded-lg shadow-sm transition-colors"
                    style={{ fontSize: "0.85rem", padding: "0.45rem 1rem" }}
                  >
                    Done
                  </button>
                </div>
              </div>
            ) : isPinProtected ? (
              <div data-testid="seed-pin-challenge">
                <p style={{ fontSize: "0.85rem", color: "#475569", margin: "0 0 1rem 0" }}>
                  App Lock is active. Please enter your 6-digit PIN to authenticate before revealing the master seed.
                </p>
                <div style={{ marginBottom: "1rem" }}>
                  <label style={{ display: "block", fontSize: "0.85rem", fontWeight: 600, marginBottom: "0.35rem" }}>
                    Enter 6-Digit PIN:
                  </label>
                  <input
                    type="password"
                    inputMode="numeric"
                    maxLength={6}
                    data-testid="seed-pin-input"
                    value={seedPin}
                    onChange={(e) => {
                      setSeedPin(e.target.value.replace(/\D/g, ""));
                      setSeedPinError(null);
                    }}
                    placeholder="••••••"
                    autoFocus
                    style={{
                      width: "100%",
                      padding: "0.55rem 0.75rem",
                      borderRadius: "6px",
                      border: "1px solid var(--border-card)",
                      background: "var(--surface-sunken)",
                      color: "var(--text-primary)",
                      fontSize: "1.1rem",
                      letterSpacing: "0.2em",
                      textAlign: "center",
                      boxSizing: "border-box",
                    }}
                  />
                </div>

                {seedPinError && (
                  <div
                    data-testid="seed-pin-error"
                    style={{
                      marginBottom: "0.75rem",
                      color: "#dc2626",
                      fontSize: "0.82rem",
                      fontWeight: 600,
                    }}
                  >
                    {seedPinError}
                  </div>
                )}

                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "1rem", flexWrap: "wrap", gap: "0.5rem" }}>
                  {appPrefs?.app_lock_prf_hash ? (
                    <button
                      type="button"
                      data-testid="seed-biometric-verify"
                      onClick={handleVerifyBiometricsAndReveal}
                      className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                      style={{ fontSize: "0.82rem", padding: "0.45rem 0.85rem" }}
                    >
                      {"\uD83D\uDC64"} Verify with Biometrics
                    </button>
                  ) : <div />}

                  <div style={{ display: "flex", gap: "0.5rem" }}>
                    <button
                      type="button"
                      onClick={closeSeedModal}
                      className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                      style={{ fontSize: "0.82rem", padding: "0.45rem 0.85rem" }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      data-testid="seed-pin-submit"
                      onClick={handleVerifyPinAndReveal}
                      disabled={seedPin.length !== 6}
                      className="btn-primary bg-violet-600 hover:bg-violet-700 text-white font-medium rounded-lg shadow-sm transition-colors"
                      style={{ fontSize: "0.85rem", padding: "0.45rem 1rem" }}
                    >
                      Verify &amp; Reveal
                    </button>
                  </div>
                </div>
              </div>
            ) : (
              <div data-testid="seed-text-confirm">
                <p style={{ fontSize: "0.85rem", color: "#475569", margin: "0 0 1rem 0" }}>
                  App Lock is not currently configured. To protect against accidental revelation, type the confirmation phrase below:
                </p>
                <div className="form-group" style={{ marginBottom: "1rem" }}>
                  <label style={{ display: "block", fontSize: "0.82rem", fontWeight: 600, marginBottom: "0.35rem" }}>
                    Type <code>REVEAL MY SEED</code> to confirm:
                  </label>
                  <input
                    type="text"
                    data-testid="seed-confirm-input"
                    value={seedConfirmText}
                    onChange={(e) => setSeedConfirmText(e.target.value)}
                    placeholder="REVEAL MY SEED"
                    style={{
                      width: "100%",
                      padding: "0.55rem 0.75rem",
                      borderRadius: "6px",
                      border: "1px solid var(--border-card)",
                      background: "var(--surface-sunken)",
                      color: "var(--text-primary)",
                      fontSize: "0.88rem",
                      boxSizing: "border-box",
                    }}
                  />
                </div>
                <div style={{ display: "flex", justifyContent: "flex-end", gap: "0.5rem", marginTop: "1rem" }}>
                  <button
                    type="button"
                    onClick={closeSeedModal}
                    className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                    style={{ fontSize: "0.82rem", padding: "0.45rem 0.85rem" }}
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    data-testid="seed-confirm-btn"
                    onClick={executeRevealSeed}
                    disabled={!seedConfirmValid}
                    className="btn-primary bg-violet-600 hover:bg-violet-700 text-white font-medium rounded-lg shadow-sm transition-colors"
                    style={{
                      fontSize: "0.85rem",
                      padding: "0.45rem 1rem",
                      opacity: seedConfirmValid ? 1 : 0.5,
                      cursor: seedConfirmValid ? "pointer" : "not-allowed",
                    }}
                  >
                    Show Seed
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ========== Backup Password Modal ========== */}
      {showBackupPassword && (
        <div className="modal-overlay" data-testid="backup-password-modal" onClick={() => setShowBackupPassword(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()} style={{ maxWidth: "440px" }}>
            <h3>Set Backup Password</h3>
            <p className="muted" style={{ fontSize: "0.85rem" }}>
              Choose a strong password. This password is required to restore the backup.
            </p>
            <div className="form-group">
              <label>Password</label>
              <input
                type="password"
                data-testid="backup-password-input"
                value={backupPassword}
                onChange={(e) => setBackupPassword(e.target.value)}
                placeholder="Enter backup password"
                autoFocus
              />
            </div>
            <div style={{ display: "flex", gap: "0.75rem", marginTop: "1rem", justifyContent: "flex-end" }}>
              <button
                type="button"
                onClick={() => setShowBackupPassword(false)}
                className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
              >
                Cancel
              </button>
              <button
                type="button"
                data-testid="confirm-download-backup-btn"
                onClick={executeExport}
                disabled={!backupPassword || backupLoading}
                className="btn-primary bg-violet-600 hover:bg-violet-700 text-white font-medium rounded-lg shadow-sm transition-colors"
                style={{ fontSize: "0.85rem", padding: "0.45rem 1rem" }}
              >
                {backupLoading ? "Encrypting..." : "Export Backup"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ========== Restore Password Modal ========== */}
      {showRestorePassword && (
        <div
          className="modal-overlay"
          data-testid="restore-password-modal"
          onClick={() => {
            setShowRestorePassword(false);
            setPendingRestoreBytes(null);
          }}
        >
          <div className="modal-content" onClick={(e) => e.stopPropagation()} style={{ maxWidth: "440px" }}>
            <h3>Restore Backup</h3>
            <p className="muted" style={{ fontSize: "0.85rem" }}>
              Enter the password used when this backup was created. This will overwrite your current vault, contacts, and preferences.
            </p>
            <div className="form-group">
              <label>Backup Password</label>
              <input
                type="password"
                data-testid="restore-password-input"
                value={restorePassword}
                onChange={(e) => setRestorePassword(e.target.value)}
                placeholder="Enter backup password"
                autoFocus
              />
            </div>
            <div style={{ display: "flex", gap: "0.75rem", marginTop: "1rem", justifyContent: "flex-end" }}>
              <button
                type="button"
                onClick={() => {
                  setShowRestorePassword(false);
                  setPendingRestoreBytes(null);
                }}
                className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
              >
                Cancel
              </button>
              <button
                type="button"
                data-testid="confirm-restore-backup-btn"
                onClick={executeRestore}
                disabled={!restorePassword || restoreLoading}
                className="btn-destructive bg-rose-50 hover:bg-rose-100 dark:bg-rose-950/30 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-900 font-medium rounded-lg transition-colors"
                style={{ fontSize: "0.85rem", padding: "0.45rem 1rem" }}
              >
                {restoreLoading ? "Restoring..." : "Restore & Overwrite"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ========== Revoke All Sessions Confirmation Modal ========== */}
      {showRevokeModal && (
        <div
          className="modal-overlay"
          data-testid="kill-switch-modal"
          onClick={() => {
            if (!revokeLoading) setShowRevokeModal(false);
          }}
        >
          <div className="modal-content" onClick={(e) => e.stopPropagation()} style={{ maxWidth: "480px" }}>
            <h3 style={{ color: "#dc2626" }}>{"\uD83D\uDED1"} Confirm Global Session Revocation</h3>
            <div
              style={{
                background: "#fef2f2",
                border: "1px solid #fecaca",
                borderRadius: "8px",
                padding: "0.75rem 1rem",
                marginBottom: "1rem",
                fontSize: "0.88rem",
                color: "#991b1b",
                lineHeight: "1.5",
              }}
            >
              This will immediately log you out of all web browsers and satellite apps. You will need to re-authenticate with iyou_home to sign back in.
            </div>
            <div style={{ display: "flex", gap: "0.75rem", marginTop: "1rem", justifyContent: "flex-end" }}>
              <button
                type="button"
                onClick={() => setShowRevokeModal(false)}
                disabled={revokeLoading}
                className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
              >
                Cancel
              </button>
              <button
                type="button"
                data-testid="confirm-revoke-sessions-btn"
                onClick={handleConfirmRevoke}
                disabled={revokeLoading}
                className="btn-destructive bg-rose-50 hover:bg-rose-100 dark:bg-rose-950/30 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-900 font-medium rounded-lg transition-colors"
                style={{ fontSize: "0.85rem", padding: "0.45rem 1rem", fontWeight: 600 }}
              >
                {revokeLoading ? "Revoking..." : "Confirm Revocation"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ========== Set / Change App Lock PIN Modal ========== */}
      {showPinModal && (
        <div
          className="modal-overlay"
          onClick={() => {
            setShowPinModal(false);
            setNewPin("");
            setConfirmPin("");
            setLockErrorMessage(null);
          }}
        >
          <div className="modal-content" onClick={(e) => e.stopPropagation()} style={{ maxWidth: "400px" }}>
            <h3>{appPrefs?.app_lock_pin_hash ? "Change App Lock PIN" : "Set 6-Digit App Lock PIN"}</h3>
            <p className="muted" style={{ fontSize: "0.85rem", marginBottom: "1rem" }}>
              Enter a 6-digit numeric PIN to protect access to iyou_home.
            </p>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSavePin();
              }}
            >
              <div className="form-group">
                <label>New 6-Digit PIN</label>
                <input
                  type="password"
                  inputMode="numeric"
                  maxLength={6}
                  value={newPin}
                  onChange={(e) => setNewPin(e.target.value.replace(/\D/g, ""))}
                  placeholder="6 digits"
                  autoFocus
                  required
                />
              </div>
              <div className="form-group">
                <label>Confirm PIN</label>
                <input
                  type="password"
                  inputMode="numeric"
                  maxLength={6}
                  value={confirmPin}
                  onChange={(e) => setConfirmPin(e.target.value.replace(/\D/g, ""))}
                  placeholder="Re-enter 6 digits"
                  required
                />
              </div>
              {lockErrorMessage && (
                <div
                  style={{
                    marginBottom: "1rem",
                    background: "#fef2f2",
                    border: "1px solid #fecaca",
                    color: "#b91c1c",
                    padding: "0.5rem 0.75rem",
                    borderRadius: "6px",
                    fontSize: "0.85rem",
                  }}
                >
                  {lockErrorMessage}
                </div>
              )}
              <div style={{ display: "flex", gap: "0.75rem", justifyContent: "flex-end", marginTop: "1rem" }}>
                <button
                  type="button"
                  onClick={() => {
                    setShowPinModal(false);
                    setNewPin("");
                    setConfirmPin("");
                    setLockErrorMessage(null);
                  }}
                  className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                  style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={newPin.length !== 6 || confirmPin.length !== 6}
                  className="btn-primary bg-violet-600 hover:bg-violet-700 text-white font-medium rounded-lg shadow-sm transition-colors"
                  style={{
                    fontSize: "0.85rem",
                    padding: "0.45rem 1rem",
                    opacity: newPin.length !== 6 || confirmPin.length !== 6 ? 0.5 : 1,
                  }}
                >
                  Save PIN
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ========== Rollback Confirmation Modal ========== */}
      {showRollbackConfirm && (
        <div className="modal-overlay" onClick={() => setShowRollbackConfirm(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()} style={{ maxWidth: "460px" }}>
            <h3 style={{ color: "#dc2626" }}>Confirm Binary Rollback</h3>
            <p className="muted" style={{ fontSize: "0.85rem", lineHeight: "1.5", marginBottom: "1rem" }}>
              Are you sure you want to replace the current executable with the previous binary snapshot? This will restore the prior version. You should restart the application after rollback.
            </p>
            <div style={{ display: "flex", gap: "0.75rem", justifyContent: "flex-end" }}>
              <button
                type="button"
                onClick={() => setShowRollbackConfirm(false)}
                disabled={rollbackLoading}
                className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleExecuteRollback}
                disabled={rollbackLoading}
                className="btn-destructive bg-rose-50 hover:bg-rose-100 dark:bg-rose-950/30 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-900 font-medium rounded-lg transition-colors"
                style={{ fontSize: "0.85rem", padding: "0.45rem 1rem", fontWeight: 600 }}
              >
                {rollbackLoading ? "Restoring…" : "Confirm Rollback"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ========== Factory Wipe Vault Confirmation Modal (portaled to document.body) ========== */}
      {showWipeConfirmModal &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            className="modal-overlay"
            data-testid="wipe-vault-modal"
            onClick={handleCloseWipeModal}
          >
            <div
              className="modal-content"
              onClick={(e) => e.stopPropagation()}
              style={{ maxWidth: "480px" }}
            >
              <h3 style={{ color: "#dc2626", marginTop: 0 }}>
                {"\u26A0\uFE0F"} Factory Wipe Vault
              </h3>
              <div
                style={{
                  background: "rgba(220, 38, 38, 0.08)",
                  border: "1px solid rgba(220, 38, 38, 0.35)",
                  borderRadius: "8px",
                  padding: "0.75rem 1rem",
                  marginBottom: "1rem",
                  fontSize: "0.85rem",
                  color: "var(--status-danger, #dc2626)",
                  lineHeight: "1.5",
                }}
              >
                This permanently erases your local Level 0 Anchor, all personas, saved contacts,
                paired companions, and app lock settings, and returns iyou_home to the initial
                setup screen where you can create a new identity or import from iyou_mobile or an
                encrypted <code>.iyoubackup</code> archive / Master Seed.
              </div>
              <div className="form-group" style={{ marginBottom: "1rem" }}>
                <label
                  htmlFor="wipe-vault-confirm-input"
                  style={{
                    display: "block",
                    fontSize: "0.82rem",
                    fontWeight: 600,
                    marginBottom: "0.35rem",
                    color: "var(--text-primary)",
                  }}
                >
                  Type <code>WIPE VAULT</code> to confirm:
                </label>
                <input
                  id="wipe-vault-confirm-input"
                  type="text"
                  data-testid="wipe-vault-confirm-input"
                  value={wipeConfirmInput}
                  onChange={(e) => {
                    setWipeConfirmInput(e.target.value);
                    setWipeErrorMsg(null);
                  }}
                  placeholder="WIPE VAULT"
                  disabled={isGenerating}
                  autoFocus
                  style={{
                    width: "100%",
                    padding: "0.55rem 0.75rem",
                    borderRadius: "6px",
                    border: "1px solid var(--border-card)",
                    background: "var(--surface-sunken)",
                    color: "var(--text-primary)",
                    fontFamily: "var(--font-mono, monospace)",
                    fontSize: "0.9rem",
                    boxSizing: "border-box",
                  }}
                />
              </div>
              {wipeErrorMsg && (
                <div
                  data-testid="wipe-vault-error"
                  style={{
                    marginBottom: "0.85rem",
                    padding: "0.5rem 0.75rem",
                    borderRadius: "6px",
                    background: "rgba(220, 38, 38, 0.1)",
                    border: "1px solid rgba(220, 38, 38, 0.35)",
                    color: "var(--status-danger, #dc2626)",
                    fontSize: "0.82rem",
                    fontWeight: 600,
                  }}
                >
                  {wipeErrorMsg}
                </div>
              )}
              <div style={{ display: "flex", gap: "0.75rem", justifyContent: "flex-end" }}>
                <button
                  type="button"
                  data-testid="cancel-wipe-vault-btn"
                  onClick={handleCloseWipeModal}
                  disabled={isGenerating}
                  className="btn-secondary bg-slate-100 hover:bg-slate-200 dark:bg-slate-800 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 border border-slate-300 dark:border-slate-700 font-medium rounded-lg transition-colors"
                  style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  data-testid="confirm-wipe-vault-btn"
                  onClick={handleWipeAndReset}
                  disabled={isGenerating || wipeConfirmInput.trim() !== "WIPE VAULT"}
                  className="btn-destructive bg-rose-50 hover:bg-rose-100 dark:bg-rose-950/30 text-rose-600 dark:text-rose-400 border border-rose-200 dark:border-rose-900 font-medium rounded-lg transition-colors"
                  style={{
                    fontSize: "0.85rem",
                    padding: "0.45rem 1rem",
                    fontWeight: 600,
                    opacity: isGenerating || wipeConfirmInput.trim() !== "WIPE VAULT" ? 0.5 : 1,
                    cursor:
                      isGenerating || wipeConfirmInput.trim() !== "WIPE VAULT"
                        ? "not-allowed"
                        : "pointer",
                  }}
                >
                  {isGenerating ? "Wiping Vault..." : "Factory Wipe Vault"}
                </button>
              </div>
            </div>
          </div>,
          document.body,
        )}

      {/* ========== Import Leaf Provisioning Bundle Modal (portaled to document.body) ========== */}
      {showLeafImportModal &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            className="modal-overlay"
            data-testid="keys-import-leaf-modal"
            onClick={() => !leafImportBusy && setShowLeafImportModal(false)}
          >
            <div
              className="modal-content"
              onClick={(e) => e.stopPropagation()}
              style={{ maxWidth: "520px" }}
            >
              <h3 style={{ marginTop: 0, color: "var(--text-primary)" }}>
                🌱 Import Leaf Provisioning Bundle
              </h3>
              <p style={{ fontSize: "0.84rem", color: "var(--text-secondary)", lineHeight: 1.5, marginTop: 0 }}>
                Load a <code>.json</code> bundle or paste the leaf provisioning / Stage 3
                graduation bundle JSON. This provisions this device with a brand-new independent
                Level 0 root seed while preserving the child&apos;s exact <code>did:key</code> and
                Nostr public key.
              </p>
              <div style={{ marginBottom: "0.75rem" }}>
                <button
                  type="button"
                  data-testid="keys-load-leaf-file-btn"
                  onClick={handlePickLeafBundleForDevice}
                  disabled={leafImportBusy}
                  style={{ fontSize: "0.8rem", padding: "0.35rem 0.75rem" }}
                >
                  📂 Load .json File
                </button>
              </div>
              <textarea
                data-testid="keys-leaf-bundle-textarea"
                value={leafBundleInput}
                onChange={(e) => {
                  setLeafBundleInput(e.target.value);
                  setLeafImportError(null);
                }}
                placeholder='Paste DependentProvisioningBundle JSON ({"bundle_version":"1.0",...})'
                rows={6}
                disabled={leafImportBusy}
                style={{
                  width: "100%",
                  fontFamily: "var(--font-mono, monospace)",
                  fontSize: "0.78rem",
                  padding: "0.6rem",
                  borderRadius: "6px",
                  border: "1px solid var(--border-card)",
                  background: "var(--surface-sunken)",
                  color: "var(--text-primary)",
                  boxSizing: "border-box",
                  marginBottom: "0.85rem",
                }}
              />
              {leafImportError && (
                <div
                  data-testid="keys-leaf-import-error"
                  style={{
                    marginBottom: "0.85rem",
                    padding: "0.5rem 0.75rem",
                    borderRadius: "6px",
                    background: "rgba(220, 38, 38, 0.1)",
                    border: "1px solid rgba(220, 38, 38, 0.35)",
                    color: "var(--status-danger, #dc2626)",
                    fontSize: "0.82rem",
                    fontWeight: 600,
                  }}
                >
                  {leafImportError}
                </div>
              )}
              <div style={{ display: "flex", gap: "0.75rem", justifyContent: "flex-end" }}>
                <button
                  type="button"
                  onClick={() => setShowLeafImportModal(false)}
                  disabled={leafImportBusy}
                  style={{ fontSize: "0.85rem", padding: "0.45rem 0.9rem" }}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  data-testid="keys-confirm-leaf-import-btn"
                  onClick={handleImportLeafBundleForDevice}
                  disabled={leafImportBusy || !leafBundleInput.trim()}
                  style={{
                    fontSize: "0.85rem",
                    padding: "0.45rem 1rem",
                    fontWeight: 600,
                    background: "#10b981",
                    color: "#ffffff",
                    border: "none",
                    borderRadius: "6px",
                    opacity: leafImportBusy || !leafBundleInput.trim() ? 0.5 : 1,
                    cursor: leafImportBusy || !leafBundleInput.trim() ? "not-allowed" : "pointer",
                  }}
                >
                  {leafImportBusy ? "Importing…" : "Import Leaf Bundle"}
                </button>
              </div>
            </div>
          </div>,
          document.body,
        )}

      {/* ========== Update Vetting Modal ========== */}
      <UpdateVettingModal
        isOpen={showVettingModal}
        onClose={() => setShowVettingModal(false)}
        updateMetadata={vettedUpdate}
        onInstallComplete={() => {
          setHasRollback(true);
          setShowVettingModal(false);
        }}
        onSkipVersion={async (version) => {
          const next = { ...updatePrefs, ignored_version: version };
          setUpdatePrefs(next);
          try {
            await invoke("set_update_preferences", { prefs: next });
          } catch (e) {
            console.error("Failed to save ignored version:", e);
          }
        }}
      />
    </div>
  );
}
