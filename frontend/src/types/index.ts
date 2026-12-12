export interface User {
  id: string
  email: string
  full_name: string | null
  is_active: boolean
  is_superuser: boolean
  scopes: string[]
  mfa_enabled: boolean
  created_at: string
  updated_at: string
  last_login: string | null
}

export interface LoginRequest {
  email: string
  password: string
  remember_me?: boolean
}

export interface RegisterRequest {
  email: string
  password: string
  full_name?: string
}

export interface Token {
  access_token: string
  refresh_token: string
  token_type: string
  expires_in: number
}

export interface Asset {
  id: string
  name: string
  type: AssetType
  value: string
  description: string | null
  tags: string[]
  criticality: AssetCriticality
  status: AssetStatus
  metadata: Record<string, any>
  parent_id: string | null
  organization_id: string
  discovered_at: string
  last_seen: string
  last_scanned: string | null
  scan_status: string
  risk_score: number
  created_at: string
  updated_at: string
  vulnerabilities_count: number
  open_vulnerabilities: number
  critical_vulnerabilities: number
  children: Asset[]
}

export type AssetType =
  | 'domain'
  | 'subdomain'
  | 'ip_address'
  | 'cidr'
  | 'url'
  | 'service'
  | 'certificate'
  | 'email'
  | 'social_media'
  | 'mobile_app'
  | 'cloud_resource'
  | 'iot_device'

export type AssetStatus = 'active' | 'inactive' | 'unknown' | 'decommissioned'

export type AssetCriticality = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface AssetCreate {
  name: string
  type: AssetType
  value: string
  description?: string
  tags?: string[]
  criticality?: AssetCriticality
  status?: AssetStatus
  metadata?: Record<string, any>
  parent_id?: string
}

export interface AssetUpdate {
  name?: string
  type?: AssetType
  value?: string
  description?: string
  tags?: string[]
  criticality?: AssetCriticality
  status?: AssetStatus
  metadata?: Record<string, any>
  parent_id?: string
}

export interface AssetListResponse {
  assets: Asset[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface Vulnerability {
  id: string
  cve_id: string | null
  title: string
  description: string | null
  severity: VulnerabilitySeverity
  cvss_score: number | null
  cvss_vector: string | null
  cwe_ids: string[]
  references: string[]
  tags: string[]
  status: VulnerabilityStatus
  exploit_status: ExploitStatus
  remediation: string | null
  published_at: string | null
  discovered_at: string
  last_seen: string
  created_at: string
  updated_at: string
  affected_assets_count: number
  affected_assets: Array<{
    id: string
    name: string
    value: string
    risk_score: number
  }>
}

export type VulnerabilitySeverity = 'critical' | 'high' | 'medium' | 'low' | 'none' | 'unknown'

export type VulnerabilityStatus = 'open' | 'in_progress' | 'remediated' | 'false_positive' | 'accepted_risk' | 'ignored'

export type ExploitStatus = 'not_available' | 'poc_available' | 'exploit_available' | 'active_exploitation'

export interface VulnerabilityCreate {
  cve_id?: string
  title: string
  description?: string
  severity?: VulnerabilitySeverity
  cvss_score?: number
  cvss_vector?: string
  cwe_ids?: string[]
  references?: string[]
  tags?: string[]
  affected_assets?: string[]
}

export interface VulnerabilityUpdate {
  title?: string
  description?: string
  severity?: VulnerabilitySeverity
  cvss_score?: number
  cvss_vector?: string
  cwe_ids?: string[]
  references?: string[]
  tags?: string[]
  status?: VulnerabilityStatus
  exploit_status?: ExploitStatus
  remediation?: string
}

export interface VulnerabilityListResponse {
  vulnerabilities: Vulnerability[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface Scan {
  id: string
  name: string
  scan_types: ScanType[]
  targets: string[]
  options: Record<string, any>
  status: ScanStatus
  progress: number
  results: Record<string, any>
  error: string | null
  started_at: string | null
  completed_at: string | null
  created_at: string
  updated_at: string
}

export type ScanType =
  | 'subdomain_enumeration'
  | 'port_scan'
  | 'service_detection'
  | 'ssl_certificate'
  | 'dns_records'
  | 'whois'
  | 'technology_detection'
  | 'content_discovery'
  | 'vulnerability_scan'
  | 'threat_intelligence'

export type ScanStatus = 'pending' | 'running' | 'completed' | 'failed' | 'cancelled'

export interface ScanCreate {
  name: string
  scan_types: ScanType[]
  targets: string[]
  options?: Record<string, any>
  asset_ids?: string[]
}

export interface ScanListResponse {
  scans: Scan[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface RiskScore {
  asset_id: string
  asset_name: string
  asset_value: string
  risk_score: number
  risk_level: RiskLevel
  risk_factors: RiskFactor[]
  vulnerability_count: number
  critical_vulns: number
  high_vulns: number
  last_calculated: string
  trend: RiskTrend
  trend_change: number
}

export type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'none'

export type RiskTrend = 'increasing' | 'decreasing' | 'stable'

export interface RiskFactor {
  name: string
  value: number
  weight: number
  description: string
}

export interface PortfolioRisk {
  overall_score: number
  overall_level: RiskLevel
  total_assets: number
  assets_at_risk: number
  critical_assets: number
  high_risk_assets: number
  by_criticality: Record<string, number>
  by_type: Record<string, number>
  top_risks: RiskScore[]
  risk_trend: RiskTrend
  trend_data: Array<{ date: string; score: number }>
}

export interface PaginatedResponse<T> {
  data: T[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface ApiError {
  error: string
  details?: Record<string, any>
  path: string
}

export type TargetType = 'url' | 'domain' | 'ip' | 'cidr' | 'auto'

export interface RCEScanRequest {
  target: string
  target_type: TargetType
  deep_scan: boolean
  check_known_cves: boolean
  check_bbp_programs: boolean
}

export interface RCEFinding {
  target: string
  target_type: string
  vulnerability_type: string
  cve_id: string | null
  severity: string
  cvss_score: number
  description: string
  evidence: Record<string, any>
  exploit_available: boolean
  exploit_url: string | null
  remediation: string
  references: string[]
  discovered_at: string
}

export interface RCEScanResponse {
  scan_id: string
  target: string
  target_type: string
  status: string
  findings: RCEFinding[]
  total_findings: number
  critical_findings: number
  high_findings: number
  started_at: string
  completed_at: string | null
}

export interface BBPProgram {
  platform: string
  program_name: string
  handle: string
  url: string
  scope: string[]
  out_of_scope: string[]
  rewards: Record<string, any>
  rce_relevant: boolean
}

export interface BBPProgramsResponse {
  programs: BBPProgram[]
  total: number
  rce_relevant_count: number
}

export interface RCEScanHistoryItem {
  scan_id: string
  target: string
  target_type: string
  status: string
  findings_count: number
  critical_count: number
  high_count: number
  created_at: string
}

// =============================================================================
// Environment Scanner Types
// =============================================================================

export type ScanCategory = 
  | 'rce' 
  | 'cve' 
  | 'vulnerability' 
  | 'misconfiguration' 
  | 'info_disclosure' 
  | 'exposed_service' 
  | 'ssl_tls'

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface EnvironmentScanTarget {
  target: string
  target_type: TargetType
  metadata: Record<string, any>
}

export interface EnvironmentFinding {
  id: string
  target: string
  target_type: string
  category: ScanCategory
  title: string
  description: string
  severity: FindingSeverity
  cvss_score: number
  cve_id: string | null
  evidence: Record<string, any>
  remediation: string
  references: string[]
  discovered_at: string
}

export interface EnvironmentScanStats {
  total: number
  critical: number
  high: number
  medium: number
  low: number
  info: number
}

export interface EnvironmentScanRequest {
  targets: string[]
  output_formats: string[]
  include_remediation: boolean
}

export interface EnvironmentScanResponse {
  scan_id: string
  targets: EnvironmentScanTarget[]
  findings: EnvironmentFinding[]
  stats: EnvironmentScanStats
  started_at: string
  completed_at: string
  duration_seconds: number
  report_paths: Record<string, string | null>
}

export interface EnvironmentScanHistoryItem {
  scan_id: string
  targets: string[]
  total_findings: number
  critical_findings: number
  high_findings: number
  status: string
  created_at: string
  report_paths: Record<string, string | null>
}