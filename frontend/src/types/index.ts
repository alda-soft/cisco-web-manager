export interface UserProfile {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: 'super_admin' | 'network_engineer' | 'helpdesk' | 'read_only';
  role_label: string;
  auth_source: 'local' | 'ad' | 'radius';
  is_active: boolean;
  two_factor_enabled: boolean;
  permissions: string[];
  last_login_at: string | null;
}

export interface LoginResponse {
  requires_2fa: boolean;
  challenge_type?: 'email' | 'radius';
  challenge_token?: string | null;
  access_token?: string | null;
  token_type: string;
  idle_timeout_minutes: number;
  user?: UserProfile | null;
  message: string;
  dev_otp_hint?: string | null;
}

export interface UserItem {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: string;
  role_label: string;
  auth_source: string;
  is_active: boolean;
  two_factor_enabled: boolean;
  effective_2fa: boolean;
  global_2fa_enforced: boolean;
  global_2fa_exempt: boolean;
  failed_login_attempts: number;
  locked_until: string | null;
  last_login_at: string | null;
  created_at: string;
  restrict_devices: boolean;
  allowed_device_ids: number[];
  allowed_device_hostnames: string[];
}

export interface DeviceLocationItem {
  id: number;
  name: string;
  description: string;
  device_count: number;
  created_at: string;
}

export interface CredentialProfile {
  id: number;
  name: string;
  description: string;
  username: string;
  has_enable_secret: boolean;
  device_count: number;
  created_at: string;
}

export interface DeviceItem {
  id: number;
  hostname: string;
  ip_address: string;
  ssh_port: number;
  device_type: 'cisco_ios' | 'cisco_xe' | 'cisco_nxos';
  driver_mode: 'mock' | 'netmiko';
  legacy_ssh: boolean;
  model: string;
  ios_version: string;
  location: string;
  tags: string;
  credential_profile_id: number | null;
  credential_profile_name: string | null;
  has_custom_credentials: boolean;
  status: 'online' | 'offline' | 'unknown';
  protected_port_count: number;
  last_checked_at: string | null;
  last_backup_at: string | null;
  created_at: string;
}

export interface PortItem {
  name: string;
  short_name: string;
  description: string;
  status: 'connected' | 'notconnect' | 'disabled' | 'err-disabled' | string;
  admin_status: 'up' | 'down';
  vlan: string;
  mode: 'access' | 'trunk' | 'routed';
  duplex: string;
  speed: string;
  media_type: 'rj45' | 'sfp' | 'mgmt' | 'logical' | string;
  poe_supported: boolean;
  poe_status: 'on' | 'off' | 'n/a';
  poe_watts: number;
  mac_count: number;
  connected_macs: string[];
  is_protected: boolean;
  protected_reason: string | null;
}

export interface VlanItem {
  vlan_id: number;
  name: string;
  status: string;
  port_count: number;
}

export interface DevicePortsResponse {
  device_id: number;
  hostname: string;
  model: string;
  driver_mode: string;
  ports: PortItem[];
  vlans: VlanItem[];
}

export interface DryRunResponse {
  device_id: number;
  hostname: string;
  port_name: string;
  allowed: boolean;
  blocked_reason: string | null;
  commands: string[];
  summary: string;
  before: Record<string, string>;
  after: Record<string, string>;
}

export interface PortActionResult {
  success: boolean;
  message: string;
  commands: string[];
  output: string;
  saved_config: boolean;
  port: PortItem | null;
}

export interface AuditLogItem {
  id: number;
  user_id: number | null;
  username: string;
  role: string;
  ip_address: string;
  device_id: number | null;
  device_hostname: string;
  action: string;
  target: string;
  before_state: string;
  after_state: string;
  summary: string;
  status: 'success' | 'failed' | 'blocked';
  created_at: string;
}

export interface AuthLogItem {
  id: number;
  username: string;
  auth_source: string;
  ip_address: string;
  event_type: string;
  details: string;
  success: boolean;
  created_at: string;
}

export interface CommandLogItem {
  id: number;
  user_id: number | null;
  username: string;
  device_id: number | null;
  device_hostname: string;
  commands: string;
  output: string;
  dry_run: boolean;
  success: boolean;
  duration_ms: number;
  created_at: string;
}

export interface DashboardSummary {
  kpis: {
    total_devices: number;
    online_devices: number;
    offline_devices: number;
    protected_ports: number;
    active_alerts: number;
    changes_24h: number;
    blocked_24h: number;
    failed_logins_24h: number;
  };
  locations: Array<{
    location: string;
    total: number;
    online: number;
    offline: number;
  }>;
  health_devices: DeviceHealthItem[];
  recent_audits: AuditLogItem[];
}

export interface AllSystemSettings {
  ad: {
    enabled: boolean;
    server_url: string;
    domain: string;
    base_dn: string;
    use_ssl: boolean;
    verify_cert: boolean;
    require_starttls?: boolean;
    group_role_mapping: Record<string, string>;
  };
  radius: {
    enabled: boolean;
    server_host: string;
    server_port: number;
    secondary_host: string;
    secondary_port: number;
    shared_secret: string;
    nas_identifier: string;
    timeout_seconds: number;
    role_source: 'attribute_only' | 'attribute_or_existing';
    group_role_mapping: Record<string, string>;
  };
  smtp: {
    enabled: boolean;
    host: string;
    port: number;
    username: string;
    password: string;
    from_email: string;
    use_tls: boolean;
  };
  security: {
    enforce_2fa_globally: boolean;
    exempt_local_admin_from_2fa: boolean;
    auto_enable_2fa_for_ad: boolean;
    default_login_method: 'local' | 'ad' | 'radius';
    idle_timeout_minutes: number;
    max_failed_logins: number;
    lockout_minutes: number;
    auto_write_memory: boolean;
  };
  backup: {
    scheduled_enabled: boolean;
    schedule_time: string;
    retention_days: number;
    pre_change_snapshot: boolean;
  };
  alerts: {
    enabled: boolean;
    cpu_threshold: number;
    memory_threshold: number;
    detect_config_drift: boolean;
    email_enabled: boolean;
    email_recipients: string;
    teams_webhook_url: string;
    slack_webhook_url: string;
  };
  syslog: {
    enabled: boolean;
    host: string;
    port: number;
    protocol: 'udp' | 'tcp';
  };
}

export interface ConfigBackupItem {
  id: number;
  device_id: number;
  device_hostname: string;
  trigger_type: 'manual' | 'scheduled' | 'pre_change' | string;
  created_by: string;
  note: string;
  config_hash: string;
  line_count: number;
  size_bytes: number;
  has_changes: boolean;
  created_at: string;
}

export interface DiffRow {
  kind: 'equal' | 'added' | 'removed' | 'changed';
  left_line_no: number | null;
  right_line_no: number | null;
  left_text: string;
  right_text: string;
}

export interface ConfigDiffResponse {
  device_id: number;
  hostname: string;
  masked: boolean;
  left_backup: ConfigBackupItem;
  right_backup: ConfigBackupItem;
  identical: boolean;
  added_lines: number;
  removed_lines: number;
  rows: DiffRow[];
}

export interface FinderMatch {
  device_id: number;
  device_hostname: string;
  device_ip: string;
  location: string;
  port_name: string;
  port_short_name: string;
  port_description: string;
  port_status: string;
  port_mode: string;
  vlan: string;
  mac_address: string;
  ip_address: string | null;
  is_uplink: boolean;
  is_protected: boolean;
  poe_status: string;
  poe_watts: number;
  match_reason: string;
}

export interface FinderResponse {
  query: string;
  normalized_query: string;
  scanned_devices: number;
  skipped_offline: number;
  duration_ms: number;
  total_matches: number;
  matches: FinderMatch[];
  checked_at: string;
}

export interface BulkDryRunTarget {
  device_id: number;
  hostname: string;
  ip_address: string;
  status: string;
  will_skip: boolean;
  skip_reason: string | null;
}

export interface BulkDryRunResponse {
  allowed: boolean;
  blocked_reason: string | null;
  title: string;
  commands: string[];
  targets: BulkDryRunTarget[];
}

export interface BulkJobItem {
  id: number;
  device_id: number | null;
  device_hostname: string;
  device_ip: string;
  status: 'success' | 'failed' | 'skipped' | string;
  output: string;
  duration_ms: number;
}

export interface BulkJob {
  id: number;
  template_type: string;
  title: string;
  commands_text: string;
  created_by: string;
  save_config: boolean;
  total_devices: number;
  succeeded_count: number;
  failed_count: number;
  skipped_count: number;
  status: string;
  created_at: string;
  items: BulkJobItem[];
}

export interface DeviceHealthItem {
  device_id: number;
  hostname: string;
  ip_address: string;
  location: string;
  model: string;
  status: string;
  cpu_percent: number;
  memory_percent: number;
  temperature_c: number;
  uptime: string;
  interfaces_up: number;
  interfaces_total: number;
  poe_used_watts: number;
  poe_budget_watts: number;
  config_drift: boolean;
  cpu_alert: boolean;
  memory_alert: boolean;
}

export interface HealthOverviewResponse {
  cpu_threshold: number;
  memory_threshold: number;
  checked_at: string;
  devices: DeviceHealthItem[];
  new_alerts_created: number;
}

export interface AlertEventItem {
  id: number;
  severity: 'critical' | 'warning' | 'info' | string;
  category: string;
  device_id: number | null;
  device_hostname: string;
  title: string;
  message: string;
  notified_channels: string;
  is_acknowledged: boolean;
  acknowledged_by: string;
  acknowledged_at: string | null;
  created_at: string;
}
