export type ViewId =
  | 'chat'
  | 'incidents'
  | 'tasks'
  | 'playbooks'
  | 'agents'
  | 'skills'
  | 'tools'
  | 'knowledge'
  | 'models';

export type TaskSubTab = 'single' | 'swarm' | 'schedule';

export type CoreErrorCode =
  | 'AGENT_UNAVAILABLE'
  | 'COLD_START_TIMEOUT'
  | 'EXECUTION_TIMEOUT'
  | 'EXECUTION_FAILED'
  | 'SCHEMA_PARSE_FAILED'
  | 'POOL_EXHAUSTED'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'BAD_REQUEST'
  | 'FILE_TOO_LARGE'
  | 'BRIDGE_UNREACHABLE';

export interface ApiErrorBody {
  code: CoreErrorCode | string;
  message: string;
  detail?: Record<string, unknown>;
}

export interface PlatformUser {
  user_id: string;
  username: string;
  role: 'platform_admin' | 'agent_admin' | 'readonly';
  allowed_profiles: string[];
}

export interface PlatformMePayload {
  user: PlatformUser;
  bridge_mode: 'mock' | 'remote';
  auth_mode: 'dev' | 'platform';
  max_upload_mb: number;
}

export interface RuntimeStatusInfo {
  status: 'running' | 'stopped' | 'pending_recycle';
  pid: number | null;
  active_sessions: number;
  active_tasks: number;
  memory_rss_mb: number;
  last_active_at: string;
  pending_config_change: boolean;
}

export interface McpServerItem {
  id: string;
  name: string;
  category: string;
  transport: 'http' | 'stdio';
  target: string;
  status: 'connected' | 'error';
  secret_configured: boolean;
  secret_masked: string;
  tools: string[];
  origin?: 'upstream' | 'local';
}

export type ProfileLineageMode = 'managed' | 'derived' | 'standalone';

export interface ProfileUpstreamStatus {
  lineage_mode: ProfileLineageMode;
  upstream_ref: string | null;
  upstream_source_id: string | null;
  derived_from: string | null;
  direct_reference: boolean;
  upstream_version: string | null;
  synced_version: string | null;
  has_updates: boolean;
  pending_count: number;
  ignored: boolean;
}

export interface ProfileItem {
  name: string;
  display_name: string;
  description: string;
  enabled: boolean;
  tier: 'resident' | 'on_demand';
  task_concurrency_limit: number;
  model: string;
  provider_id: string;
  reasoning_effort: 'Off' | 'Low' | 'Medium' | 'High';
  agents_md: string;
  soul_md: string;
  enabled_toolsets: string[];
  shared_skills: string[];
  synced_shared_skills: string[];
  last_skill_sync_at: string | null;
  profile_skills: string[];
  bound_kb_ids: string[];
  gateway_tools?: string[];
  mcp_servers: McpServerItem[];
  runtime: RuntimeStatusInfo;
  lineage_mode?: ProfileLineageMode;
  upstream_ref?: string | null;
  upstream_source_id?: string | null;
  derived_from?: string | null;
  direct_reference?: boolean;
  upstream_status?: ProfileUpstreamStatus;
}

export type ProfileCreationMode = 'adopt_native' | 'derive' | 'blank';

export interface NativeProfileItem {
  source_id: string;
  slug: string;
  source_scope:
    | 'catalog_distribution'
    | 'hermes_home_default'
    | 'hermes_home_profiles'
    | 'bridge_profiles_dir'
    | 'platform_profiles';
  category: string;
  display_name: string;
  description: string;
  version: string | null;
  already_managed: boolean;
  can_adopt: boolean;
  can_derive: boolean;
  direct_reference_on_adopt: boolean;
  detected_files: string[];
  skills: string[];
  upstream_mcp_count: number;
  has_env: boolean;
  prefill: {
    name: string;
    display_name: string;
    description: string;
    tier: 'resident' | 'on_demand';
    task_concurrency_limit: number;
    model: string;
    provider_id: string;
    reasoning_effort: ProfileItem['reasoning_effort'];
    agents_md: string;
    soul_md: string;
    enabled_toolsets: string[];
    shared_skills: string[];
    bound_kb_ids: string[];
  };
}

export interface NativeProfilesPayload {
  items: NativeProfileItem[];
  summary: {
    total: number;
    catalog_count: number;
    host_native_count: number;
    platform_count: number;
    adoptable_count: number;
  };
}

export interface UpstreamDiffLine {
  type: 'hunk' | 'add' | 'remove' | 'context';
  text: string;
}

export interface UpstreamTextDiffModule {
  key: 'agents_md' | 'soul_md';
  filename: string;
  status: 'unchanged' | 'upstream_updated' | 'local_only_modified' | 'conflict_both_modified';
  has_change: boolean;
  local_content?: string;
  upstream_content?: string;
  local_hash?: string;
  upstream_hash?: string;
  base_hash?: string;
  diff_lines: UpstreamDiffLine[];
}

export interface UpstreamToolsDiff {
  has_change: boolean;
  added: string[];
  removed: string[];
  current_toolsets: string[];
  upstream_toolsets: string[];
  high_risk_added: string[];
}

export interface UpstreamMcpDiffItem {
  id: string;
  name: string;
  category: string;
  transport: string;
  target: string;
  tools: string[];
  status: 'add' | 'update' | 'remove' | 'local_only_modified' | 'unchanged';
  has_change: boolean;
}

export interface UpstreamSkillDiffItem {
  skill_id: string;
  status: 'add' | 'update' | 'conflict' | 'local_only_modified' | 'unchanged';
  has_change: boolean;
  local_content?: string;
  upstream_content?: string;
  upstream_hash?: string;
  diff_lines: UpstreamDiffLine[];
}

export interface ProfileUpstreamDiffPayload {
  profile: string;
  lineage_mode: ProfileLineageMode;
  upstream_ref: string;
  upstream_source_id: string;
  upstream_source_scope?: string;
  upstream_version: string;
  synced_version: string;
  has_updates: boolean;
  pending_count: number;
  ignored?: boolean;
  ignored_upstream_version?: string | null;
  prompts: {
    agents_md: UpstreamTextDiffModule;
    soul_md: UpstreamTextDiffModule;
  };
  tools_mcp: {
    tools: UpstreamToolsDiff;
    mcps: UpstreamMcpDiffItem[];
    protected_local_mcps: Array<{ id: string; name: string }>;
  };
  skills: {
    items: UpstreamSkillDiffItem[];
    local_only_skills: string[];
  };
}

export interface UpstreamSyncRequest {
  sync_agents_md: boolean;
  sync_soul_md: boolean;
  sync_tools: boolean;
  mcp_ids: string[];
  skill_ids: string[];
}

export interface UpstreamSyncResult {
  pre_snapshot_id: string;
  post_snapshot_id: string;
  applied: {
    agents_md: boolean;
    soul_md: boolean;
    tools: boolean;
    mcp_ids: string[];
    skill_ids: string[];
  };
  remaining_diff?: ProfileUpstreamDiffPayload;
}

export interface WorkbenchAgentItem {
  name: string;
  display_name: string;
  description: string;
  tier: 'resident' | 'on_demand';
  runtime_status: 'running' | 'stopped' | 'pending_recycle';
  model: string;
  bound_kb_ids: string[];
}

export interface ConversationItem {
  id: string;
  profile: string;
  creator_id: string;
  title: string;
  source_type: 'manual' | 'alert' | 'ticket' | 'incident';
  source_id: string | null;
  archived: boolean;
  created_at: string;
  last_active_at: string;
  last_seq: number;
}

export interface MessageItem {
  id: string;
  conversation_id: string;
  seq: number;
  role: 'user' | 'assistant';
  event_type: 'text' | 'tool_call';
  content?: string;
  call_id?: string;
  tool_name?: string;
  args_summary?: string;
  status?: 'running' | 'ok' | 'error';
  result_summary?: string;
  has_full_output?: boolean;
  created_at?: string;
}

export type WsDownstreamEvent =
  | {
      seq: number;
      type: 'status';
      state: 'agent_starting' | 'ready' | 'interrupted';
      message: string;
    }
  | {
      seq: number;
      type: 'text_delta';
      message_id: string;
      delta: string;
    }
  | {
      seq: number;
      type: 'tool_call_start';
      message_id: string;
      call_id: string;
      tool_name: string;
      args_summary: string;
    }
  | {
      seq: number;
      type: 'tool_call_end';
      message_id: string;
      call_id: string;
      tool_name?: string;
      args_summary?: string;
      status: 'ok' | 'error';
      result_summary: string;
      has_full_output: boolean;
    }
  | {
      seq: number;
      type: 'turn_end';
      message_id: string;
    }
  | {
      seq: number;
      type: 'error';
      code: string;
      message: string;
    }
  | {
      seq: number;
      type: 'pong';
    };

export interface SharedSkillItem {
  name: string;
  title: string;
  category: string;
  viking_uri: string;
  description: string;
  allowed_tools: string[];
  tags: string[];
  updated_at: string;
  content: string;
}

export interface MachineSkillItem {
  name: string;
  title: string;
  category: string;
  source: 'machine';
  read_only: boolean;
  version: string;
  description: string;
  content: string;
}

export interface ToolsetMetadataItem {
  id: string;
  name: string;
  category: string;
  desc: string;
  risk_level: 'low' | 'medium' | 'high';
  is_default: boolean;
}

export interface McpGatewayInfo {
  status: 'connected' | 'degraded' | 'unconfigured' | string;
  source_mode: 'local_dev_gateway' | 'remote_gateway' | 'unconfigured' | string;
  display_endpoint: string;
  synced_at: string | null;
  latency_ms: number | null;
  error: string | null;
  config_mode: 'env_readonly' | string;
}

export interface McpGatewaySummary {
  total_tools: number;
  filtered_tools: number;
  service_type_count: number;
  intranet_tools: number;
  cross_network_tools: number;
  network_zone_count: number;
}

export interface McpGatewayServiceSummary {
  service_type: string;
  label: string;
  description: string;
  total_count: number;
  intranet_count: number;
  cross_network_count: number;
  network_zones: string[];
}

export interface McpGatewayZoneSummary {
  network_zone: string;
  label: string;
  is_cross_network: boolean;
  count: number;
}

export interface McpGatewayToolItem {
  name: string;
  network_zone: string;
  network_label: string;
  is_cross_network: boolean;
  service_type: string;
  service_label: string;
  function_name: string;
  route_path: string;
  description: string;
  risk_level: 'low' | 'medium' | 'high';
  input_schema: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  authorized_profiles: string[];
}

export interface McpGatewayCatalogPayload {
  gateway: McpGatewayInfo;
  summary: McpGatewaySummary;
  services: McpGatewayServiceSummary[];
  network_zones: McpGatewayZoneSummary[];
  tools: McpGatewayToolItem[];
}

export interface McpGatewayTestResult {
  ok: boolean;
  tool_name: string;
  latency_ms: number;
  is_error: boolean;
  output_text: string;
  output_json: unknown;
}

export interface KbDocumentItem {
  id: string;
  filename: string;
  size_kb: number;
  status: 'indexed' | 'syncing';
  chunks: number;
  updated_at: string;
  viking_uri?: string;
}

export interface KnowledgeBaseItem {
  id: string;
  name: string;
  viking_uri: string;
  description: string;
  status: 'ready' | 'indexing';
  documents: KbDocumentItem[];
}

export interface RecallHitItem {
  kb_id: string;
  kb_name: string;
  viking_uri: string;
  filename: string;
  score: number;
  abstract?: string;
  snippet: string;
}

export interface KbOverviewResult {
  uri: string;
  kb_id: string;
  filename: string;
  layer: 'L1_overview';
  overview: string;
  source: string;
}

export interface KbReadResult {
  uri: string;
  kb_id: string;
  filename: string;
  layer: 'L2_detail';
  content: string;
  truncated: boolean;
  source: string;
}

export interface OpenVikingHealthInfo {
  mode: string;
  status: string;
  url: string;
  error?: string;
}

export interface OpenVikingMemoryItem {
  id: string;
  viking_uri: string;
  category: string;
  summary: string;
  source_conversation_id: string;
  committed_at: string;
}

export interface ProviderModelItem {
  id: string;
  display_name: string;
  context_window: string;
  capability: string;
  enabled: boolean;
}

export interface ProviderItem {
  id: string;
  name: string;
  protocol: string;
  base_url: string;
  configured: boolean;
  api_key_masked: string;
  latency_ms: number;
  applied_profiles: string[];
  models: ProviderModelItem[];
}

export interface TaskRunItem {
  task_id: string;
  idempotency_key: string;
  agent: string;
  caller: string;
  input: string;
  output_schema: Record<string, unknown>;
  timeout_sec: number;
  status: 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled' | 'timeout';
  queue_position: number;
  result_text: string | null;
  result_json: Record<string, unknown> | null;
  error_code: string | null;
  error_message: string | null;
  created_at: string;
  finished_at: string | null;
  deduplicated?: boolean;
}

export interface RuntimeProcessItem extends RuntimeStatusInfo {
  profile: string;
  display_name: string;
  tier: 'resident' | 'on_demand';
  task_concurrency_limit: number;
}

export interface ConfigSnapshotItem {
  id: string;
  commit_hash: string;
  trigger_action: string;
  summary: string;
  operator: string;
  created_at: string;
  retention_days: number;
}

export interface PermissionLogItem {
  id: string;
  target_type: 'conversation' | 'task_run';
  target_id: string;
  profile: string;
  user_id: string;
  tool_name: string;
  args_summary: string;
  decision: 'yolo_auto_allow';
  risk_level: 'low' | 'medium' | 'high';
  timestamp: string;
}

export interface MgmtAuditItem {
  id: string;
  operator: string;
  profile: string;
  endpoint: string;
  summary: string;
  snapshot_id: string;
  high_risk: boolean;
  timestamp: string;
}

export interface ToastItem {
  id: string;
  message: string;
  type: 'info' | 'success' | 'warn';
}

// ==================== Multi-Agent Kanban Swarm Workbench (v2.2) ====================

export type SwarmStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'archived';

export interface SwarmCriteriaProgress {
  total: number;
  satisfied: number;
  insufficient: number;
  unsatisfied: number;
}

export interface SwarmListItem {
  id: string;
  title: string;
  mission_type: string;
  source_type: string;
  source_id: string | null;
  source_url: string | null;
  related_objects: string[];
  original_goal: string;
  status: SwarmStatus;
  queue_reason: string;
  failure_reason: string;
  invalid_synthesizer_done: boolean;
  running_workers: number;
  worker_total: number;
  criteria_progress: SwarmCriteriaProgress;
  profiles: string[];
  creator_id: string;
  cancelled_at: string | null;
  archived_at: string | null;
  created_at: string;
  updated_at: string;
  last_activity_at: string;
}

export interface SwarmScopeConfig {
  tenant?: string;
  targets?: string[];
  time_window?: string;
  constraints_note?: string;
}

export interface SwarmCriterionItem {
  id: string;
  title: string;
  status: 'satisfied' | 'unsatisfied' | 'insufficient_evidence' | 'pending';
  evidence_refs: string[];
  gap_note: string;
}

export interface SwarmNodeRunItem {
  id: string;
  profile: string;
  status: string;
  outcome: string;
  summary: string;
  error: string;
  started_at: string | null;
  ended_at: string | null;
}

export interface SwarmNodeItem {
  task_id: string;
  role: 'root' | 'worker' | 'verifier' | 'synthesizer';
  is_current_synthesizer: boolean;
  title: string;
  assignee: string;
  status: string;
  result: string;
  consecutive_failures: number;
  last_failure_error: string | null;
  started_at: string | null;
  completed_at: string | null;
  has_log: boolean;
  runs: SwarmNodeRunItem[];
}

export interface SwarmProfilePermissionItem {
  name: string;
  display_name: string;
  enabled_toolsets: string[];
  bound_kb_ids: string[];
  mcp_names: string[];
  read_only: boolean;
}

export interface SwarmCommentItem {
  id: string;
  task_id: string;
  author: string;
  body: string;
  created_at: string | null;
}

export interface SwarmParentRef {
  id: string;
  title: string;
  source_id?: string | null;
}

export interface SwarmSynthesizerResult {
  verdict: string;
  summary: string;
  criteria_results: SwarmCriterionItem[];
  unresolved_items: string[];
  evidence_refs: string[];
}

export interface SwarmLinkItem {
  from_task_id: string;
  to_task_id: string;
  link_type: string;
}

export interface SwarmDetail extends SwarmListItem {
  root_task_id: string;
  verifier_task_id: string;
  synthesizer_task_id: string;
  scope: SwarmScopeConfig;
  criteria: SwarmCriterionItem[];
  parent_swarms: SwarmParentRef[];
  timeout_sec: number;
  active_pids: number[];
  profile_permissions: SwarmProfilePermissionItem[];
  nodes: SwarmNodeItem[];
  links: SwarmLinkItem[];
  comments: SwarmCommentItem[];
  final_result: SwarmSynthesizerResult | null;
  synthesizer_validation_error: string;
}

export interface SwarmTemplateItem {
  id: string;
  name: string;
  label: string;
  category: string;
  mission_type: string;
  description: string;
  is_builtin: boolean;
  default_goal: string;
  default_background: string;
  default_scope: SwarmScopeConfig;
  default_criteria: Array<{ id: string; title: string }>;
  default_planning_mode?: 'fixed' | 'auto';
  default_planner?: string;
  default_candidate_profiles?: string[];
  default_workers: Array<{ profile: string; title: string }>;
  default_verifier: string;
  default_synthesizer: string;
  default_timeout_sec: number;
  variables?: TemplateVariableDef[];
  updated_at?: string;
}

export interface SwarmTemplatePayload {
  id?: string;
  name: string;
  category: string;
  mission_type: string;
  description: string;
  default_goal: string;
  default_background: string;
  default_scope: SwarmScopeConfig;
  default_criteria: Array<{ id: string; title: string }>;
  default_planning_mode?: 'fixed' | 'auto';
  default_planner?: string;
  default_candidate_profiles?: string[];
  default_workers: Array<{ profile: string; title: string }>;
  default_verifier: string;
  default_synthesizer: string;
  default_timeout_sec: number;
  variables?: TemplateVariableDef[];
}

export interface SwarmPrefillPayload {
  template: SwarmTemplateItem;
  title: string;
  goal: string;
  background: string;
  source_type: string;
  source_id: string;
  source_url: string;
  related_objects: string[];
  parent_swarm_ids: string[];
  criteria: Array<{ id: string; title: string }>;
  scope: SwarmScopeConfig;
}

export interface SwarmCreatePayload {
  planning_mode?: 'fixed' | 'auto';
  planner?: string;
  candidate_profiles?: string[];
  title?: string;
  goal?: string;
  background?: string;
  mission_type?: string;
  source_type?: string;
  source_id?: string | null;
  source_url?: string | null;
  related_objects?: string[];
  scope?: SwarmScopeConfig;
  criteria?: Array<{ id: string; title: string }>;
  workers?: Array<{ profile: string; title: string }>;
  verifier?: string;
  synthesizer?: string;
  parent_swarm_ids?: string[];
  timeout_sec?: number;
  idempotency_key?: string;
  template_id?: string | null;
  variables?: Record<string, string>;
}

export interface SwarmExecuteResponse {
  swarm_id: string;
  status: SwarmStatus;
  verdict?: string | null;
  summary?: string | null;
  criteria_results: SwarmCriterionItem[];
  unresolved_items: string[];
  evidence_refs: string[];
  swarm: SwarmDetail;
}

export interface SwarmNodeLogPayload {
  swarm_id: string;
  task_id: string;
  content: string;
  truncated: boolean;
}

export interface PendingSwarmLaunch {
  action?: 'create' | 'detail';
  swarmId?: string;
  templateId?: string;
  sourceType?: string;
  sourceId?: string;
  sourceUrl?: string;
  parentSwarmId?: string;
  title?: string;
  goal?: string;
  background?: string;
}

// ==================== Unified Task Center (v3.0) ====================

export interface TemplateVariableDef {
  key: string;
  label: string;
  required: boolean;
  default_value?: string;
  placeholder?: string;
}

export interface SingleTaskCriterionResult {
  id: string;
  title: string;
  status: 'satisfied' | 'unsatisfied' | 'insufficient_evidence' | 'pending' | string;
  note?: string;
}

export interface SingleTaskTemplateItem {
  id: string;
  name: string;
  category: string;
  description: string;
  is_builtin: boolean;
  default_agent: string;
  default_title: string;
  default_goal: string;
  default_boundaries: string;
  default_criteria: Array<{ id: string; title: string }>;
  default_output_schema: Record<string, unknown>;
  default_timeout_sec: number;
  variables: TemplateVariableDef[];
  updated_at?: string;
}

export interface SingleTaskTemplatePayload {
  id?: string;
  name: string;
  category: string;
  description: string;
  default_agent: string;
  default_title: string;
  default_goal: string;
  default_boundaries: string;
  default_criteria: Array<{ id: string; title: string }>;
  default_output_schema?: Record<string, unknown>;
  default_timeout_sec: number;
  variables?: TemplateVariableDef[];
}

export interface SingleTaskRunItem extends TaskRunItem {
  run_id?: string;
  title?: string;
  goal?: string;
  boundaries?: string;
  acceptance_criteria?: Array<{ id: string; title: string }>;
  criteria_results?: SingleTaskCriterionResult[];
  template_id?: string | null;
  variables?: Record<string, string>;
  trigger_source?: 'manual' | 'api' | 'schedule' | string;
  schedule_id?: string | null;
  duration_ms?: number | null;
  runtime_protocol?: string;
}

export interface SingleTaskSubmitPayload {
  agent?: string;
  title?: string;
  goal?: string;
  boundaries?: string;
  acceptance_criteria?: Array<{ id: string; title: string }>;
  template_id?: string | null;
  variables?: Record<string, string>;
  output_schema?: Record<string, unknown>;
  idempotency_key?: string;
  timeout_sec?: number;
}

export interface ScheduledTaskItem {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  target_type: 'single' | 'swarm' | 'playbook';
  source_mode: 'template' | 'custom';
  template_id: string | null;
  variables: Record<string, unknown>;
  custom_payload: Record<string, unknown>;
  cron_expr: string;
  timezone: string;
  overlap_policy: 'skip' | 'allow';
  timeout_sec: number;
  next_run_at: string | null;
  last_run_at: string | null;
  last_status?: string | null;
  last_run_status?: string | null;
  last_target_id: string | null;
  running_run_id?: string | null;
  creator_id: string;
  created_at: string;
  updated_at: string;
}

export interface ScheduledTaskPayload {
  name: string;
  description?: string;
  enabled?: boolean;
  target_type: 'single' | 'swarm' | 'playbook';
  source_mode: 'template' | 'custom';
  template_id?: string | null;
  variables?: Record<string, unknown>;
  custom_payload?: Record<string, unknown>;
  cron_expr: string;
  timezone?: string;
  overlap_policy?: 'skip' | 'allow';
  timeout_sec?: number;
}

export type ScheduledTaskPatchPayload = Partial<ScheduledTaskPayload>;

export interface ScheduleRunItem {
  id: string;
  schedule_id: string;
  trigger_mode: 'cron' | 'manual' | 'scheduled' | string;
  target_type: 'single' | 'swarm' | 'playbook' | string;
  target_id: string | null;
  status: 'triggered' | 'dispatched' | 'completed' | 'failed' | 'skipped' | 'skipped_overlap' | string;
  rendered_variables?: Record<string, unknown>;
  error_message: string | null;
  triggered_at: string;
  finished_at?: string | null;
}

// ==================== Playbook Orchestration (v4.0 — DBOS Transact) ====================

export type PlaybookNodeType =
  | 'trigger_manual'
  | 'trigger_webhook'
  | 'trigger_schedule'
  | 'logic_condition'
  | 'logic_parallel'
  | 'logic_foreach'
  | 'logic_approval'
  | 'logic_delay'
  | 'logic_transform'
  | 'custom_http'
  | 'custom_mcp'
  | 'custom_script'
  | 'agent_single'
  | 'agent_swarm';

export interface PlaybookVariableDef {
  key: string;
  label: string;
  type: 'string' | 'number' | 'boolean' | 'array' | 'object';
  required: boolean;
  default_value?: unknown;
  description?: string;
}

export interface PlaybookNodePosition {
  x: number;
  y: number;
}

export interface PlaybookNode {
  id: string;
  type: PlaybookNodeType;
  label: string;
  position: PlaybookNodePosition;
  config: Record<string, unknown>;
}

export interface PlaybookEdge {
  id: string;
  source: string;
  target: string;
  source_handle?: string | null;
  label?: string | null;
}

export interface PlaybookDSL {
  schema_version: string;
  variables: PlaybookVariableDef[];
  nodes: PlaybookNode[];
  edges: PlaybookEdge[];
}

export interface PlaybookItem {
  id: string;
  name: string;
  category: string;
  description: string;
  is_builtin: boolean;
  status: 'draft' | 'published' | 'disabled' | string;
  current_version: number;
  dsl: PlaybookDSL;
  node_count: number;
  edge_count: number;
  creator_id: string;
  created_at: string;
  updated_at: string;
}

export interface PlaybookVersionItem {
  id: string;
  playbook_id: string;
  version: number;
  dsl: PlaybookDSL;
  change_note: string;
  published_by: string;
  published_at: string;
}

export interface PlaybookNodeCatalogItem {
  type: PlaybookNodeType;
  category: 'trigger' | 'logic' | 'custom' | 'agent' | string;
  label: string;
  description: string;
  default_config: Record<string, unknown>;
}

export interface PlaybookCapabilitiesPayload {
  node_catalog: PlaybookNodeCatalogItem[];
  agents: Array<{
    name: string;
    display_name: string;
    description: string;
    enabled_toolsets: string[];
    gateway_tools: string[];
  }>;
  gateway_tools: Array<{
    name: string;
    desc: string;
    risk_level: string;
  }>;
  mcp_servers: Array<{
    id: string;
    name: string;
    target: string;
    status: string;
  }>;
}

export interface PlaybookRunItem {
  id: string;
  playbook_id: string;
  playbook_name: string;
  version: number;
  trigger_source: 'manual' | 'webhook' | 'schedule' | 'fork' | string;
  trigger_payload: Record<string, unknown>;
  status: 'queued' | 'running' | 'waiting_approval' | 'succeeded' | 'failed' | 'cancelled' | string;
  current_node_id: string | null;
  context: Record<string, unknown>;
  error_code: string | null;
  error_message: string | null;
  forked_from_run_id: string | null;
  forked_from_step: number | null;
  idempotency_key: string | null;
  creator_id: string;
  started_at: string;
  finished_at: string | null;
  last_seq: number;
}

export interface PlaybookStepLogItem {
  id: string;
  run_id: string;
  step_seq: number;
  node_id: string;
  node_type: PlaybookNodeType | string;
  node_label: string;
  status: 'running' | 'waiting_approval' | 'succeeded' | 'failed' | 'skipped' | string;
  input: Record<string, unknown>;
  output: Record<string, unknown>;
  error_message: string | null;
  duration_ms: number;
  started_at: string;
  finished_at: string | null;
}

export interface PlaybookApprovalItem {
  id: string;
  run_id: string;
  playbook_id: string;
  playbook_name: string;
  node_id: string;
  node_label: string;
  action_summary: string;
  evidence: Record<string, unknown>;
  status: 'pending' | 'approved' | 'rejected' | 'expired' | string;
  assignee_role: string;
  sla_timeout_sec: number;
  decided_by: string | null;
  decision_comment: string | null;
  created_at: string;
  decided_at: string | null;
}

export interface PlaybookAiAssistResponse {
  name: string;
  category: string;
  description: string;
  dsl: PlaybookDSL;
  validation: {
    valid: boolean;
    errors: string[];
  };
  explanation: string;
  saved_playbook?: PlaybookItem | null;
}

export interface PendingPlaybookLaunch {
  action?: 'open' | 'ai-draft' | 'run-detail' | 'approvals';
  playbookId?: string;
  runId?: string;
  draftName?: string;
  draftCategory?: string;
  draftDescription?: string;
  draftDsl?: PlaybookDSL;
  prompt?: string;
}

// ==================== Alert & Incident Hub (v5.0) ====================

export type AlertSeverity = 'critical' | 'high' | 'medium' | 'low';
export type AlertStatus = 'new' | 'acknowledged' | 'promoted' | 'suppressed';
export type IncidentStatus =
  | 'open'
  | 'triaging'
  | 'containing'
  | 'resolved'
  | 'closed'
  | 'false_positive';
export type IncidentVerdictType =
  | 'pending'
  | 'true_positive'
  | 'false_positive'
  | 'benign_positive'
  | 'suspicious';

export interface ExtractedIocPreview {
  artifact_type: string;
  value: string;
  normalized_value: string;
  is_internal: boolean;
  source: string;
  reputation: string;
}

export interface AlertItem {
  id: string;
  external_id: string | null;
  fingerprint: string;
  source: string;
  rule_id: string;
  rule_name: string;
  title: string;
  description: string;
  severity: AlertSeverity;
  status: AlertStatus;
  asset: string;
  src_ip: string;
  dst_ip: string;
  mitre_tactic: string;
  mitre_technique: string;
  hit_count: number;
  incident_id: string | null;
  raw_payload: Record<string, unknown>;
  extracted_iocs: ExtractedIocPreview[];
  first_seen_at: string;
  last_seen_at: string;
  created_at: string;
  updated_at: string;
}

export interface AlertSummaryStats {
  total: number;
  new: number;
  acknowledged: number;
  promoted: number;
  suppressed: number;
}

export interface IncidentVerdictDetail {
  verdict?: IncidentVerdictType | string;
  confidence?: number | null;
  recommended_severity?: AlertSeverity | string | null;
  summary?: string;
  evidence?: string[];
  recommended_actions?: string[];
  source_type?: string;
  source_id?: string | null;
  agent?: string;
  updated_at?: string;
}

export interface IncidentItem {
  id: string;
  title: string;
  summary: string;
  category: string;
  severity: AlertSeverity;
  status: IncidentStatus;
  priority: 'P0' | 'P1' | 'P2' | 'P3' | string;
  source_type: string;
  source_id: string | null;
  dedup_key: string | null;
  affected_assets: string[];
  mitre_techniques: string[];
  tags: string[];
  assignee: string;
  verdict: IncidentVerdictType;
  verdict_confidence: number | null;
  verdict_detail: IncidentVerdictDetail;
  resolution_summary: string;
  alert_count: number;
  ioc_count: number;
  last_timeline_seq: number;
  pending_approval_count?: number;
  creator_id: string;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
  closed_at: string | null;
}

export interface IncidentSummaryStats {
  total_open: number;
  critical_high: number;
  pending_approvals: number;
  new_alerts: number;
}

export interface IncidentArtifactItem {
  id: string;
  incident_id: string;
  artifact_type: string;
  value: string;
  normalized_value: string;
  is_internal: boolean;
  source: string;
  reputation: 'unknown' | 'benign' | 'suspicious' | 'malicious' | string;
  enrichment: Record<string, unknown>;
  related_incident_count: number;
  first_seen_at: string;
  updated_at: string;
}

export interface IncidentTimelineItem {
  id: string;
  incident_id: string;
  seq: number;
  event_type: string;
  actor_type: 'user' | 'agent' | 'playbook' | 'system' | string;
  actor_id: string;
  summary: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface IncidentLinkItem {
  id: string;
  incident_id: string;
  link_type: 'conversation' | 'task' | 'swarm' | 'playbook_run' | 'approval' | 'kb_doc' | string;
  target_id: string;
  title: string;
  meta: Record<string, unknown>;
  created_at: string;
}

export interface IncidentTaskItem {
  id: string;
  incident_id: string;
  title: string;
  status: 'pending' | 'in_progress' | 'done' | string;
  priority: 'P0' | 'P1' | 'P2' | 'P3' | string;
  assignee: string;
  playbook_id: string | null;
  notes: string;
  due_at: string | null;
  completed_at: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetailPayload {
  incident: IncidentItem;
  alerts: AlertItem[];
  artifacts: IncidentArtifactItem[];
  timeline: IncidentTimelineItem[];
  links: IncidentLinkItem[];
  tasks?: IncidentTaskItem[];
  approvals: PlaybookApprovalItem[];
}

export interface PendingIncidentLaunch {
  action?: 'open' | 'create';
  incidentId?: string;
  title?: string;
  summary?: string;
  sourceType?: string;
  sourceId?: string;
}

export interface ArtifactRelatedIncidentItem {
  id: string;
  title: string;
  category: string;
  severity: AlertSeverity;
  priority: string;
  status: IncidentStatus;
  verdict: IncidentVerdictType;
  verdict_confidence: number | null;
  updated_at: string;
  artifact_type: string;
  matched_value: string;
  reputation: string;
  is_internal: boolean;
}

export interface BatchOperationSkippedItem {
  id: string;
  reason: string;
}

export interface AlertBatchResponse {
  action: 'suppress' | 'activate' | 'promote_new' | 'merge' | string;
  succeeded_ids: string[];
  skipped: BatchOperationSkippedItem[];
  incident: IncidentItem | null;
  updated_count: number;
}

export interface IncidentBatchResponse {
  action: 'close' | 'false_positive' | 'reopen' | 'set_status' | string;
  target_status: IncidentStatus | string;
  succeeded_ids: string[];
  skipped: BatchOperationSkippedItem[];
  updated_count: number;
}

export type FollowupNoteType =
  | 'manual_note'
  | 'triage_result'
  | 'remediation_result'
  | 'handoff';

export interface IncidentFollowupNotePayload {
  content: string;
  note_type?: FollowupNoteType;
  title?: string;
  actor_type?: 'user' | 'agent' | 'playbook' | 'system';
  actor_id?: string;
  source_type?: 'manual' | 'task' | 'swarm' | 'playbook_run' | 'conversation';
  source_id?: string;
  verdict_candidate?: Record<string, unknown>;
  metadata?: Record<string, unknown>;
}

// ==================== Lookup Tables, Automation Rules, Enrichment, Commands & Metrics ====================

export interface LookupTableEntry {
  value: string;
  note?: string;
  tag?: string;
}

export interface LookupTableItem {
  id: string;
  name: string;
  description: string;
  key_type: 'ip_cidr' | 'domain' | 'asset' | 'hash' | 'mixed' | string;
  entries: LookupTableEntry[];
  entry_count: number;
  is_seed: boolean;
  updated_by: string;
  created_at: string;
  updated_at: string;
}

export type AutomationRuleEventType = 'alert_ingest' | 'incident_created';
export type AutomationRuleOp = 'eq' | 'neq' | 'contains' | 'in' | 'in_lookup_table';
export type AutomationRuleActionType =
  | 'suppress_alert'
  | 'escalate_severity'
  | 'add_tags'
  | 'auto_promote'
  | 'trigger_triage'
  | 'trigger_playbook';

export interface AutomationRuleCondition {
  field: string;
  op: AutomationRuleOp | string;
  value: unknown;
}

export interface AutomationRuleAction {
  type: AutomationRuleActionType | string;
  value?: unknown;
}

export interface AutomationRuleItem {
  id: string;
  name: string;
  description: string;
  event_type: AutomationRuleEventType | string;
  enabled: boolean;
  priority: number;
  conditions: AutomationRuleCondition[];
  actions: AutomationRuleAction[];
  hit_count: number;
  last_hit_at: string | null;
  is_seed: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface AutomationRuleTestResponse {
  rule_id: string;
  rule_name: string;
  event_type: string;
  matched: boolean;
  condition_results: Array<{
    field: string;
    op: string;
    target: unknown;
    actual: unknown;
    matched: boolean;
  }>;
  planned_actions: AutomationRuleAction[];
}

export interface IncidentEnrichResponse {
  incident_id: string;
  enriched_count: number;
  gateway_used: boolean;
  items: IncidentArtifactItem[];
}

export interface IncidentCommandResponse {
  command: string;
  arg: string;
  tool_used: string;
  gateway_used: boolean;
  result: Record<string, unknown>;
  timeline_entry: IncidentTimelineItem;
  extracted_iocs_added: number;
  task?: SingleTaskRunItem | null;
}

export interface IncidentMetricsPayload {
  summary: {
    total_incidents: number;
    open_incidents: number;
    resolved_incidents: number;
    total_alerts: number;
    suppressed_alerts: number;
    suppression_rate: number;
    false_positive_rate: number;
    mttd_minutes: number;
    mttr_minutes: number;
    total_tasks: number;
    done_tasks: number;
    task_completion_rate: number;
  };
  verdict_breakdown: Record<string, number>;
  severity_breakdown: Record<string, number>;
  source_stats: Array<{
    source: string;
    total: number;
    promoted: number;
    suppressed: number;
    new: number;
    suppression_rate: number;
  }>;
  rule_stats: Array<{
    id: string;
    name: string;
    event_type: string;
    enabled: boolean;
    hit_count: number;
    last_hit_at: string | null;
  }>;
  task_stats: {
    total: number;
    pending: number;
    in_progress: number;
    done: number;
    completion_rate: number;
  };
  approval_stats: {
    total: number;
    pending: number;
    approved: number;
    rejected: number;
    approval_rate: number;
  };
}







