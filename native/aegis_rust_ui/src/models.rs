use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSnapshot {
    pub is_checking_initial_rules: bool,
    pub destination: String,      // PROTECT, ACTIVITY, DATABASE, SETTINGS
    pub activity_tab: String,     // THREATS, HISTORY, QUARANTINE
    pub selected_scan_mode: String, // QUICK, FULL, APPS, CUSTOM
    pub is_dark: bool,
    pub theme_mode: String,       // SYSTEM, DARK, LIGHT
    pub dynamic_colors: bool,

    pub status_snackbar: Option<String>,
    pub runtime_label: String,
    pub installed_apps_count: i32,
    pub cached_clean_count: i32,
    pub eicar_sample_active: bool,

    pub is_updating_db: bool,
    pub db_update_phase: String,
    pub db_update_component: String,
    pub db_update_percent: i32,
    pub db_update_bytes_done: u64,
    pub db_update_bytes_total: u64,
    pub update_feedback: Option<String>,
    pub update_feedback_is_error: bool,

    pub db_status: DbStatusDto,
    pub diagnostics: DiagnosticsDto,
    pub settings: SettingsDto,
    pub scan_progress: ScanProgressDto,
    pub latest_scan: Option<ScanHistoryDto>,

    pub threats: Vec<ThreatDto>,
    pub selected_threat_ids: Vec<i64>,
    pub history: Vec<ScanHistoryDto>,
    pub quarantine: Vec<QuarantineDto>,
    pub honeypot_incidents: Vec<HoneypotIncidentDto>,

    pub show_removal_dialog: bool,
    pub removal_summary: Option<RemovalSummaryDto>,
    pub is_remediating: bool,
    pub can_elevate: bool,
    pub elevated_channel_label: String,

    pub rules_import_error_title: Option<String>,
    pub rules_import_error_detail: Option<String>,
    pub show_license_dialog: bool,
    pub license_text: String,

    pub has_notification_permission: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DbStatusDto {
    pub is_ready: bool,
    pub custom_rule_files: i32,
    pub total_signatures: u64,
    pub total_size_bytes: u64,
    pub version_summary: String,
    pub last_modified_at: u64,
    pub components: Vec<DbComponentDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DbComponentDto {
    pub id: String,
    pub display_name: String,
    pub file_name: String,
    pub installed: bool,
    pub signature_count: u64,
    pub build_date: String,
    pub size_bytes: u64,
    pub hash_prefix: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DiagnosticsDto {
    pub is_abi_supported: bool,
    pub supported_abis: String,
    pub database_ready: bool,
    pub root_available: bool,
    pub shizuku_running: bool,
    pub shizuku_granted: bool,
    pub ignoring_battery: bool,
    pub can_draw_overlays: bool,
    pub has_all_files_access: bool,
    pub compatibility_note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SettingsDto {
    pub auto_update_enabled: bool,
    pub wifi_only_update: bool,
    pub scan_archives: bool,
    pub detect_pua: bool,
    pub scan_on_install: bool,
    pub overlay_alerts_enabled: bool,
    pub fast_scan_enabled: bool,
    pub background_monitor_enabled: bool,
    pub in_flight_download_guard_enabled: bool,
    pub honeypot_enabled: bool,
    pub use_shizuku: bool,
    pub use_root: bool,
    pub last_update_at_ms: u64,
    pub last_update_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanProgressDto {
    pub active: bool,
    pub preparing: bool,
    pub mode: String,
    pub phase_label: String,
    pub scanned_files: i32,
    pub total_files: i32,
    pub apps_scanned: i32,
    pub total_apps: i32,
    pub inaccessible_count: i32,
    pub scanned_bytes: u64,
    pub total_bytes: u64,
    pub current_path: String,
    pub threats_found: i32,
    pub started_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ThreatDto {
    pub id: i64,
    pub file_path: String,
    pub package_name: Option<String>,
    pub app_label: Option<String>,
    pub signature: String,
    pub display_title: String,
    pub category: String,
    pub severity: String,
    pub detection_reason: String,
    pub size_bytes: u64,
    pub detected_at_ms: u64,
    pub is_system_protected: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanHistoryDto {
    pub id: i64,
    pub started_at_ms: u64,
    pub completed_at_ms: u64,
    pub mode: String,
    pub status: String,
    pub files_scanned: i32,
    pub apps_scanned: i32,
    pub inaccessible_count: i32,
    pub total_bytes_scanned: u64,
    pub threats_found_count: i32,
    pub db_version_summary: String,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct QuarantineDto {
    pub id: i64,
    pub file_name: String,
    pub original_path: String,
    pub display_title: String,
    pub signature: String,
    pub category: String,
    pub severity: String,
    pub size_bytes: u64,
    pub quarantined_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HoneypotIncidentDto {
    pub id: i64,
    pub file_path: String,
    pub event_type: String,
    pub detail: String,
    pub detected_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RemovalSummaryDto {
    pub title: String,
    pub messages: Vec<String>,
    pub all_succeeded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum UiAction {
    Navigate { destination: String },
    OpenActivityTab { tab: String },
    SelectScanMode { mode: String },
    StartScan { force_full: bool },
    PickCustomFolder,
    CancelScan,
    RestoreCoreRules,
    ImportRules,
    ClearRules,
    RunHealthCheck,
    RemoveHealthCheck,
    ToggleThreat { id: i64 },
    SelectAllThreats,
    ClearThreatSelection,
    OpenRemovalDialog,
    DismissRemovalDialog,
    ConfirmRemoval { quarantine: bool, elevated: bool },
    DismissRemovalSummary,
    IgnoreThreat { id: i64 },
    RestoreQuarantine { id: i64 },
    DeleteQuarantine { id: i64 },
    ClearHistory,
    ToggleSetting { key: String, value: bool },
    SetTheme { mode: String },
    ClearCleanCache,
    VerifyHoneypots,
    ClearHoneypotIncidents,
    RequestStorage,
    RequestNotifications,
    RequestBattery,
    RequestOverlay,
    RequestShizuku,
    PreviewCleanPopup,
    PreviewMalwareOverlay,
    OpenLicenses,
    CloseLicenses,
    DismissImportError,
    ConsumeSnackbar,
}
