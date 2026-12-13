import { apiRequest } from './http';
import type {
  AlertBatchResponse,
  AlertItem,
  AlertSummaryStats,
  ArtifactRelatedIncidentItem,
  ConfigSnapshotItem,
  ConversationItem,
  IncidentArtifactItem,
  IncidentBatchResponse,
  IncidentDetailPayload,
  IncidentFollowupNotePayload,
  IncidentItem,
  IncidentLinkItem,
  IncidentSummaryStats,
  IncidentTimelineItem,
  KbDocumentItem,
  KbOverviewResult,
  KbReadResult,
  KnowledgeBaseItem,
  MachineSkillItem,
  McpGatewayCatalogPayload,
  McpGatewayTestResult,
  McpServerItem,
  MessageItem,
  MgmtAuditItem,
  NativeProfilesPayload,
  OpenVikingHealthInfo,
  OpenVikingMemoryItem,
  PermissionLogItem,
  PlatformMePayload,
  PlaybookAiAssistResponse,
  PlaybookApprovalItem,
  PlaybookCapabilitiesPayload,
  PlaybookDSL,
  PlaybookItem,
  PlaybookRunItem,
  PlaybookStepLogItem,
  PlaybookVersionItem,
  ProfileCreationMode,
  ProfileItem,
  ProfileUpstreamDiffPayload,
  ProviderItem,
  RecallHitItem,
  RuntimeProcessItem,
  ScheduledTaskItem,
  ScheduledTaskPatchPayload,
  ScheduledTaskPayload,
  ScheduleRunItem,
  SharedSkillItem,
  SingleTaskRunItem,
  SingleTaskSubmitPayload,
  SingleTaskTemplateItem,
  SingleTaskTemplatePayload,
  UpstreamSyncRequest,
  UpstreamSyncResult,
  SwarmCreatePayload,
  SwarmDetail,
  SwarmExecuteResponse,
  SwarmListItem,
  SwarmNodeLogPayload,
  SwarmPrefillPayload,
  SwarmTemplateItem,
  SwarmTemplatePayload,
  TaskRunItem,
  ToolsetMetadataItem,
  WorkbenchAgentItem,
} from '../types';

export const platformApi = {
  getMe: () => apiRequest<PlatformMePayload>('/api/v1/me'),

  // 1. Workbench Agents & Conversations
  listEnabledAgents: () =>
    apiRequest<{ items: WorkbenchAgentItem[] }>('/api/v1/agents?enabled=true'),
  listConversations: (includeArchived = false) =>
    apiRequest<{ items: ConversationItem[] }>(
      `/api/v1/conversations?include_archived=${includeArchived}`
    ),
  createConversation: (payload: {
    profile: string;
    title?: string;
    source_type?: 'manual' | 'alert' | 'ticket' | 'incident';
    source_id?: string;
    initial_context?: string;
  }) =>
    apiRequest<{ conversation: ConversationItem }>('/api/v1/conversations', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  archiveConversation: (conversationId: string) =>
    apiRequest<{ conversation: ConversationItem }>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/archive`,
      { method: 'PATCH' }
    ),
  getMessages: (conversationId: string, afterSeq = 0) =>
    apiRequest<{ items: MessageItem[]; last_seq: number }>(
      `/api/v1/conversations/${encodeURIComponent(conversationId)}/messages?after_seq=${afterSeq}`
    ),
  getToolFullOutput: (messageId: string) =>
    apiRequest<{ message_id: string; output: string }>(
      `/api/v1/messages/${encodeURIComponent(messageId)}/tool-output`
    ),

  // 2. Profiles (1 Agent = 1 Profile)
  listProfiles: () => apiRequest<{ items: ProfileItem[] }>('/api/v1/profiles'),
  listNativeProfiles: () =>
    apiRequest<NativeProfilesPayload>('/api/v1/profiles/native'),
  createProfile: (payload: {
    name: string;
    display_name: string;
    description: string;
    tier: 'resident' | 'on_demand';
    task_concurrency_limit: number;
    model: string;
    provider_id?: string;
    reasoning_effort: ProfileItem['reasoning_effort'];
    agents_md: string;
    soul_md: string;
    use_default_tools: boolean;
    enabled_toolsets?: string[];
    shared_skills?: string[];
    bound_kb_ids: string[];
    gateway_tools?: string[];
    creation_mode?: ProfileCreationMode;
    source_ref?: string;
  }) =>
    apiRequest<{
      profile: ProfileItem;
      creation_mode?: ProfileCreationMode;
      source_ref?: string | null;
      derive_channel?: string | null;
      direct_reference?: boolean;
      installed_skills?: string[];
    }>('/api/v1/profiles', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getProfileUpstreamDiff: (name: string) =>
    apiRequest<{ diff: ProfileUpstreamDiffPayload }>(
      `/api/v1/profiles/${encodeURIComponent(name)}/upstream-diff`
    ),
  syncProfileUpstream: (name: string, payload: UpstreamSyncRequest) =>
    apiRequest<{ profile: ProfileItem; sync: UpstreamSyncResult }>(
      `/api/v1/profiles/${encodeURIComponent(name)}/upstream-sync`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  performProfileUpstreamAction: (
    name: string,
    action: 'ignore_version' | 'detach_lineage'
  ) =>
    apiRequest<{ profile: ProfileItem; action: string; ignored_version?: string }>(
      `/api/v1/profiles/${encodeURIComponent(name)}/upstream-action`,
      { method: 'POST', body: JSON.stringify({ action }) }
    ),
  updateProfile: (
    name: string,
    payload: Partial<
      Pick<
        ProfileItem,
        | 'display_name'
        | 'description'
        | 'enabled'
        | 'tier'
        | 'task_concurrency_limit'
        | 'model'
        | 'provider_id'
        | 'reasoning_effort'
        | 'agents_md'
        | 'soul_md'
        | 'enabled_toolsets'
        | 'shared_skills'
        | 'bound_kb_ids'
        | 'gateway_tools'
      >
    >
  ) =>
    apiRequest<{ profile: ProfileItem }>(
      `/api/v1/profiles/${encodeURIComponent(name)}`,
      { method: 'PATCH', body: JSON.stringify(payload) }
    ),
  deleteProfile: (name: string, deleteFiles = false) =>
    apiRequest<{ ok: boolean; action?: 'unbound' | 'deleted'; direct_reference?: boolean }>(
      `/api/v1/profiles/${encodeURIComponent(name)}?delete_files=${deleteFiles ? 'true' : 'false'}`,
      { method: 'DELETE' }
    ),
  restartProfile: (name: string) =>
    apiRequest<{ profile: ProfileItem }>(
      `/api/v1/profiles/${encodeURIComponent(name)}/restart`,
      { method: 'POST' }
    ),

  // 3. Skills (OpenViking Shared + Machine Read-Only)
  listSharedSkills: () =>
    apiRequest<{ items: SharedSkillItem[] }>('/api/v1/skills/shared'),
  createSharedSkill: (
    name: string,
    payload: {
      title: string;
      category: string;
      description: string;
      allowed_tools: string[];
      tags: string[];
      content: string;
    }
  ) =>
    apiRequest<{ skill: SharedSkillItem; openviking_synced?: boolean; warning?: string }>(
      `/api/v1/skills/shared/${encodeURIComponent(name)}`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  updateSharedSkill: (
    name: string,
    payload: {
      title: string;
      category: string;
      description: string;
      allowed_tools: string[];
      tags: string[];
      content: string;
    }
  ) =>
    apiRequest<{ skill: SharedSkillItem; openviking_synced?: boolean; warning?: string }>(
      `/api/v1/skills/shared/${encodeURIComponent(name)}`,
      { method: 'PUT', body: JSON.stringify(payload) }
    ),
  deleteSharedSkill: (name: string) =>
    apiRequest<{ ok: boolean; openviking_synced?: boolean; warning?: string }>(
      `/api/v1/skills/shared/${encodeURIComponent(name)}`,
      { method: 'DELETE' }
    ),
  listMachineSkills: () =>
    apiRequest<{ items: MachineSkillItem[] }>('/api/v1/skills/machine'),
  syncProfileSkills: (profileName: string) =>
    apiRequest<{
      profile: ProfileItem;
      synced_skills: string[];
      snapshot_id: string;
    }>(`/api/v1/profiles/${encodeURIComponent(profileName)}/skills/sync`, {
      method: 'POST',
    }),

  // 4. Tools, MCP Gateway & Per-Profile MCP
  getMcpGatewayCatalog: (params?: {
    service_type?: string;
    network_zone?: string;
    risk_level?: string;
    q?: string;
  }) => {
    const qs = new URLSearchParams();
    if (params?.service_type && params.service_type !== 'all') {
      qs.set('service_type', params.service_type);
    }
    if (params?.network_zone && params.network_zone !== 'all') {
      qs.set('network_zone', params.network_zone);
    }
    if (params?.risk_level && params.risk_level !== 'all') {
      qs.set('risk_level', params.risk_level);
    }
    if (params?.q && params.q.trim()) {
      qs.set('q', params.q.trim());
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<McpGatewayCatalogPayload>(
      `/api/v1/mcp-gateway/catalog${suffix}`
    );
  },
  syncMcpGatewayCatalog: () =>
    apiRequest<McpGatewayCatalogPayload>('/api/v1/mcp-gateway/sync', {
      method: 'POST',
    }),
  setGatewayAgentAccess: (tool_name: string, enabled: boolean) =>
    apiRequest<McpGatewayCatalogPayload>('/api/v1/mcp-gateway/tools/agent-access', {
      method: 'PATCH',
      body: JSON.stringify({ tool_name, enabled }),
    }),
  testMcpGatewayTool: (payload: {
    tool_name: string;
    arguments: Record<string, unknown>;
    confirm_high_risk?: boolean;
  }) =>
    apiRequest<McpGatewayTestResult>('/api/v1/mcp-gateway/tools/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listToolsetMetadata: () =>
    apiRequest<{ items: ToolsetMetadataItem[] }>('/api/v1/toolsets/metadata'),
  updateToolsetMetadata: (payload: {
    toolset_id: string;
    risk_level?: 'low' | 'medium' | 'high';
    is_default?: boolean;
  }) =>
    apiRequest<{ item: ToolsetMetadataItem }>('/api/v1/toolsets/metadata', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  listProfileMcp: (profileName: string) =>
    apiRequest<{ items: McpServerItem[] }>(
      `/api/v1/profiles/${encodeURIComponent(profileName)}/mcp-servers`
    ),
  addProfileMcp: (
    profileName: string,
    payload: {
      name: string;
      category: string;
      transport: 'http' | 'sse';
      target: string;
      secret?: string;
      tools: string[];
    }
  ) =>
    apiRequest<{ server: McpServerItem }>(
      `/api/v1/profiles/${encodeURIComponent(profileName)}/mcp-servers`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  deleteProfileMcp: (profileName: string, mcpId: string) =>
    apiRequest<{ ok: boolean }>(
      `/api/v1/profiles/${encodeURIComponent(profileName)}/mcp-servers/${encodeURIComponent(mcpId)}`,
      { method: 'DELETE' }
    ),
  testProfileMcp: (profileName: string, mcpId: string) =>
    apiRequest<{ ok: boolean; latency_ms: number; discovered_tools: string[] }>(
      `/api/v1/profiles/${encodeURIComponent(profileName)}/mcp-servers/${encodeURIComponent(mcpId)}/test`,
      { method: 'POST' }
    ),
  copyProfileMcp: (
    sourceProfile: string,
    payload: { mcp_id: string; target_profiles: string[] }
  ) =>
    apiRequest<{ copied_to: string[] }>(
      `/api/v1/profiles/${encodeURIComponent(sourceProfile)}/mcp-servers/copy`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),

  // 5. OpenViking Knowledge Bases & Per-Agent Memories
  listKnowledgeBases: () =>
    apiRequest<{ items: KnowledgeBaseItem[] }>('/api/v1/knowledge-bases'),
  createKnowledgeBase: (payload: { name: string; description: string }) =>
    apiRequest<{ knowledge_base: KnowledgeBaseItem }>('/api/v1/knowledge-bases', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteKnowledgeBase: (kbId: string) =>
    apiRequest<{ ok: boolean; kb_id: string; unbound_profiles?: string[] }>(
      `/api/v1/knowledge-bases/${encodeURIComponent(kbId)}`,
      { method: 'DELETE' }
    ),
  createKbMarkdownDocument: (
    kbId: string,
    payload: { filename: string; content: string }
  ) =>
    apiRequest<{ document: KbDocumentItem }>(
      `/api/v1/knowledge-bases/${encodeURIComponent(kbId)}/documents`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  deleteKbDocument: (kbId: string, docId: string) =>
    apiRequest<{ ok: boolean }>(
      `/api/v1/knowledge-bases/${encodeURIComponent(kbId)}/documents/${encodeURIComponent(docId)}`,
      { method: 'DELETE' }
    ),
  reindexKb: (kbId: string) =>
    apiRequest<{ ok: boolean; message: string }>(
      `/api/v1/knowledge-bases/${encodeURIComponent(kbId)}/reindex`,
      { method: 'POST' }
    ),
  recallKb: (payload: { query: string; profile?: string }) =>
    apiRequest<{ hits: RecallHitItem[] }>('/api/v1/knowledge-bases/recall', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  overviewKbDoc: (payload: { uri: string; profile?: string }) =>
    apiRequest<KbOverviewResult>('/api/v1/knowledge-bases/overview', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  readKbDoc: (payload: { uri: string; profile?: string }) =>
    apiRequest<KbReadResult>('/api/v1/knowledge-bases/read', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listProfileMemories: (profileName: string) =>
    apiRequest<{
      profile: string;
      viking_uri: string;
      items: OpenVikingMemoryItem[];
    }>(`/api/v1/profiles/${encodeURIComponent(profileName)}/memories`),
  deleteProfileMemory: (profileName: string, memoryId: string) =>
    apiRequest<{ ok: boolean }>(
      `/api/v1/profiles/${encodeURIComponent(profileName)}/memories/${encodeURIComponent(memoryId)}`,
      { method: 'DELETE' }
    ),

  // 6. Providers & Models
  listProviders: () =>
    apiRequest<{ items: ProviderItem[] }>('/api/v1/providers'),
  applyProviderSecret: (payload: {
    provider_id: string;
    api_key: string;
    base_url?: string;
    target_profiles: string[];
  }) =>
    apiRequest<{
      provider: ProviderItem;
      applied_profiles: string[];
      snapshot_id: string;
    }>('/api/v1/providers/apply', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // 7. Single-Shot Tasks
  listTasks: () => apiRequest<{ items: TaskRunItem[] }>('/api/v1/tasks'),
  submitTask: (payload: {
    agent: string;
    input: string;
    output_schema?: Record<string, unknown>;
    idempotency_key?: string;
    timeout_sec: number;
  }) =>
    apiRequest<{ task: TaskRunItem }>('/api/v1/tasks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getTask: (taskId: string) =>
    apiRequest<{ task: TaskRunItem }>(
      `/api/v1/tasks/${encodeURIComponent(taskId)}`
    ),
  cancelTask: (taskId: string) =>
    apiRequest<{ task: TaskRunItem }>(
      `/api/v1/tasks/${encodeURIComponent(taskId)}/cancel`,
      { method: 'POST' }
    ),

  // 8. Runtime Processes, Snapshots & Audits
  listRuntimeProcesses: () =>
    apiRequest<{
      max_processes: number;
      idle_timeout_min: number;
      runtime_version: string;
      openviking?: OpenVikingHealthInfo;
      items: RuntimeProcessItem[];
    }>('/api/v1/runtime/processes'),
  listSnapshots: () =>
    apiRequest<{ items: ConfigSnapshotItem[] }>('/api/v1/snapshots'),
  rollbackSnapshot: (snapshotId: string) =>
    apiRequest<{
      ok: boolean;
      snapshot_id: string;
      restarted_profiles: string[];
    }>(`/api/v1/snapshots/${encodeURIComponent(snapshotId)}/rollback`, {
      method: 'POST',
    }),
  listPermissionLogs: () =>
    apiRequest<{ items: PermissionLogItem[] }>('/api/v1/audit/permissions'),
  listMgmtAudits: () =>
    apiRequest<{ items: MgmtAuditItem[] }>('/api/v1/audit/management'),

  // 9. Multi-Agent Kanban Swarm Center (v2.2)
  listSwarmTemplates: () =>
    apiRequest<{ items: SwarmTemplateItem[] }>('/api/v1/swarms/templates'),
  createSwarmTemplate: (payload: SwarmTemplatePayload) =>
    apiRequest<{ template: SwarmTemplateItem }>('/api/v1/swarms/templates', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateSwarmTemplate: (templateId: string, payload: SwarmTemplatePayload) =>
    apiRequest<{ template: SwarmTemplateItem }>(
      `/api/v1/swarms/templates/${encodeURIComponent(templateId)}`,
      {
        method: 'PUT',
        body: JSON.stringify(payload),
      }
    ),
  deleteSwarmTemplate: (templateId: string) =>
    apiRequest<{ ok: boolean }>(
      `/api/v1/swarms/templates/${encodeURIComponent(templateId)}`,
      { method: 'DELETE' }
    ),
  getSwarmPrefill: (params?: {
    source_type?: string;
    source_id?: string;
    source_url?: string;
    parent_swarm_id?: string;
    template_id?: string;
  }) => {
    const qs = new URLSearchParams();
    if (params?.source_type) qs.set('source_type', params.source_type);
    if (params?.source_id) qs.set('source_id', params.source_id);
    if (params?.source_url) qs.set('source_url', params.source_url);
    if (params?.parent_swarm_id) qs.set('parent_swarm_id', params.parent_swarm_id);
    if (params?.template_id) qs.set('template_id', params.template_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<SwarmPrefillPayload>(`/api/v1/swarms/prefill${suffix}`);
  },
  listSwarms: (params?: {
    view?: 'active' | 'archived';
    q?: string;
    status?: string;
    page?: number;
    page_size?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.view) qs.set('view', params.view);
    if (params?.q) qs.set('q', params.q);
    if (params?.status) qs.set('status', params.status);
    if (params?.page) qs.set('page', String(params.page));
    if (params?.page_size) qs.set('page_size', String(params.page_size));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<{
      items: SwarmListItem[];
      total: number;
      page: number;
      page_size: number;
    }>(`/api/v1/swarms${suffix}`);
  },
  createSwarm: (payload: SwarmCreatePayload) =>
    apiRequest<{ swarm: SwarmDetail }>('/api/v1/swarms', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getSwarm: (swarmId: string) =>
    apiRequest<{ swarm: SwarmDetail }>(
      `/api/v1/swarms/${encodeURIComponent(swarmId)}`
    ),
  getSwarmNodeLog: (swarmId: string, taskId: string) =>
    apiRequest<SwarmNodeLogPayload>(
      `/api/v1/swarms/${encodeURIComponent(swarmId)}/nodes/${encodeURIComponent(taskId)}/log`
    ),
  postSwarmComment: (
    swarmId: string,
    payload: { content: string; task_id?: string }
  ) =>
    apiRequest<{ swarm: SwarmDetail }>(
      `/api/v1/swarms/${encodeURIComponent(swarmId)}/comments`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  controlSwarm: (
    swarmId: string,
    payload: {
      action: 'rename' | 'cancel' | 'retry' | 'archive' | 'restore';
      title?: string;
    }
  ) =>
    apiRequest<{ swarm: SwarmDetail }>(
      `/api/v1/swarms/${encodeURIComponent(swarmId)}/control`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  executeSwarmSync: (payload: SwarmCreatePayload) =>
    apiRequest<SwarmExecuteResponse>('/api/v1/swarms/execute', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // 10. Unified Single-Shot Task Center & Sync API (v3.0)
  listSingleTaskTemplates: () =>
    apiRequest<{ items: SingleTaskTemplateItem[] }>('/api/v1/single-tasks/templates'),
  createSingleTaskTemplate: (payload: SingleTaskTemplatePayload) =>
    apiRequest<{ template: SingleTaskTemplateItem }>('/api/v1/single-tasks/templates', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateSingleTaskTemplate: (templateId: string, payload: SingleTaskTemplatePayload) =>
    apiRequest<{ template: SingleTaskTemplateItem }>(
      `/api/v1/single-tasks/templates/${encodeURIComponent(templateId)}`,
      { method: 'PUT', body: JSON.stringify(payload) }
    ),
  deleteSingleTaskTemplate: (templateId: string) =>
    apiRequest<{ ok: boolean; deleted?: boolean }>(
      `/api/v1/single-tasks/templates/${encodeURIComponent(templateId)}`,
      { method: 'DELETE' }
    ),
  listSingleTasks: (params?: {
    status?: string;
    agent?: string;
    trigger_source?: string;
    q?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.status) qs.set('status', params.status);
    if (params?.agent) qs.set('agent', params.agent);
    if (params?.trigger_source) qs.set('trigger_source', params.trigger_source);
    if (params?.q && params.q.trim()) qs.set('q', params.q.trim());
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<{ items: SingleTaskRunItem[] }>(`/api/v1/single-tasks${suffix}`);
  },
  submitSingleTask: (payload: SingleTaskSubmitPayload) =>
    apiRequest<{ task: SingleTaskRunItem }>('/api/v1/single-tasks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  executeSingleTaskSync: (payload: SingleTaskSubmitPayload) =>
    apiRequest<{ task: SingleTaskRunItem }>('/api/v1/single-tasks/execute', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getSingleTask: (taskId: string) =>
    apiRequest<{ task: SingleTaskRunItem }>(
      `/api/v1/single-tasks/${encodeURIComponent(taskId)}`
    ),
  cancelSingleTask: (taskId: string) =>
    apiRequest<{ task: SingleTaskRunItem }>(
      `/api/v1/single-tasks/${encodeURIComponent(taskId)}/cancel`,
      { method: 'POST' }
    ),

  // 11. Scheduled Tasks (Console Only, v3.0)
  listScheduledTasks: () =>
    apiRequest<{ items: ScheduledTaskItem[] }>('/api/v1/scheduled-tasks'),
  createScheduledTask: (payload: ScheduledTaskPayload) =>
    apiRequest<{ schedule: ScheduledTaskItem }>('/api/v1/scheduled-tasks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getScheduledTask: (scheduleId: string) =>
    apiRequest<{ schedule: ScheduledTaskItem; runs: ScheduleRunItem[] }>(
      `/api/v1/scheduled-tasks/${encodeURIComponent(scheduleId)}`
    ),
  updateScheduledTask: (scheduleId: string, payload: ScheduledTaskPatchPayload) =>
    apiRequest<{ schedule: ScheduledTaskItem }>(
      `/api/v1/scheduled-tasks/${encodeURIComponent(scheduleId)}`,
      { method: 'PATCH', body: JSON.stringify(payload) }
    ),
  deleteScheduledTask: (scheduleId: string) =>
    apiRequest<{ ok: boolean; deleted?: boolean }>(
      `/api/v1/scheduled-tasks/${encodeURIComponent(scheduleId)}`,
      { method: 'DELETE' }
    ),
  triggerScheduledTask: (scheduleId: string) =>
    apiRequest<{ run: ScheduleRunItem; schedule: ScheduledTaskItem }>(
      `/api/v1/scheduled-tasks/${encodeURIComponent(scheduleId)}/trigger`,
      { method: 'POST' }
    ),
  listScheduledTaskRuns: (scheduleId: string, limit = 50) =>
    apiRequest<{ items: ScheduleRunItem[] }>(
      `/api/v1/scheduled-tasks/${encodeURIComponent(scheduleId)}/runs?limit=${limit}`
    ),
  previewCron: (payload: { cron_expr: string; timezone?: string; count?: number }) =>
    apiRequest<{ next_runs: string[] }>('/api/v1/scheduled-tasks/preview-cron', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // 12. Playbook Orchestration (v4.0 — DBOS Transact)
  getPlaybookCapabilities: () =>
    apiRequest<PlaybookCapabilitiesPayload>('/api/v1/playbooks/capabilities'),
  listPlaybooks: (params?: { category?: string; status?: string; q?: string }) => {
    const qs = new URLSearchParams();
    if (params?.category) qs.set('category', params.category);
    if (params?.status) qs.set('status', params.status);
    if (params?.q && params.q.trim()) qs.set('q', params.q.trim());
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<{ items: PlaybookItem[] }>(`/api/v1/playbooks${suffix}`);
  },
  getPlaybook: (playbookId: string) =>
    apiRequest<{ playbook: PlaybookItem; versions: PlaybookVersionItem[] }>(
      `/api/v1/playbooks/${encodeURIComponent(playbookId)}`
    ),
  createPlaybook: (payload: {
    id?: string;
    name: string;
    category?: string;
    description?: string;
    status?: string;
    dsl: PlaybookDSL;
    change_note?: string;
  }) =>
    apiRequest<{ playbook: PlaybookItem }>('/api/v1/playbooks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updatePlaybook: (
    playbookId: string,
    payload: {
      name?: string;
      category?: string;
      description?: string;
      status?: string;
      dsl?: PlaybookDSL;
      change_note?: string;
    }
  ) =>
    apiRequest<{ playbook: PlaybookItem }>(
      `/api/v1/playbooks/${encodeURIComponent(playbookId)}`,
      { method: 'PUT', body: JSON.stringify(payload) }
    ),
  deletePlaybook: (playbookId: string) =>
    apiRequest<{ ok: boolean; deleted?: boolean }>(
      `/api/v1/playbooks/${encodeURIComponent(playbookId)}`,
      { method: 'DELETE' }
    ),
  publishPlaybook: (playbookId: string, change_note = '') =>
    apiRequest<{ playbook: PlaybookItem }>(
      `/api/v1/playbooks/${encodeURIComponent(playbookId)}/publish`,
      { method: 'POST', body: JSON.stringify({ change_note }) }
    ),
  listPlaybookVersions: (playbookId: string) =>
    apiRequest<{ items: PlaybookVersionItem[] }>(
      `/api/v1/playbooks/${encodeURIComponent(playbookId)}/versions`
    ),
  validatePlaybookDsl: (dsl: PlaybookDSL) =>
    apiRequest<{ valid: boolean; errors: string[]; normalized_dsl?: PlaybookDSL | null }>(
      '/api/v1/playbooks/validate',
      { method: 'POST', body: JSON.stringify({ dsl }) }
    ),
  aiAssistPlaybook: (payload: {
    prompt: string;
    agent?: string;
    current_dsl?: PlaybookDSL | null;
    playbook_id?: string | null;
    auto_save?: boolean;
    playbook_name?: string;
    category?: string;
  }) =>
    apiRequest<PlaybookAiAssistResponse>('/api/v1/playbooks/ai-assist', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  runPlaybook: (
    playbookId: string,
    payload: {
      variables?: Record<string, unknown>;
      trigger_source?: string;
      idempotency_key?: string;
    } = {}
  ) =>
    apiRequest<{ run: PlaybookRunItem }>(
      `/api/v1/playbooks/${encodeURIComponent(playbookId)}/run`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  listPlaybookRuns: (params?: { playbook_id?: string; status?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.playbook_id) qs.set('playbook_id', params.playbook_id);
    if (params?.status) qs.set('status', params.status);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<{ items: PlaybookRunItem[] }>(`/api/v1/playbooks/runs${suffix}`);
  },
  getPlaybookRunDetail: (runId: string) =>
    apiRequest<{
      run: PlaybookRunItem;
      steps: PlaybookStepLogItem[];
      approvals: PlaybookApprovalItem[];
    }>(`/api/v1/playbooks/runs/${encodeURIComponent(runId)}`),
  cancelPlaybookRun: (runId: string) =>
    apiRequest<{ run: PlaybookRunItem }>(
      `/api/v1/playbooks/runs/${encodeURIComponent(runId)}/cancel`,
      { method: 'POST' }
    ),
  forkPlaybookRun: (runId: string, start_step = 1) =>
    apiRequest<{ run: PlaybookRunItem }>(
      `/api/v1/playbooks/runs/${encodeURIComponent(runId)}/fork`,
      { method: 'POST', body: JSON.stringify({ start_step }) }
    ),
  listPlaybookApprovals: (params?: { status?: string; run_id?: string }) => {
    const qs = new URLSearchParams();
    if (params?.status) qs.set('status', params.status);
    if (params?.run_id) qs.set('run_id', params.run_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<{ items: PlaybookApprovalItem[] }>(`/api/v1/playbooks/approvals${suffix}`);
  },
  decidePlaybookApproval: (
    approvalId: string,
    payload: { decision: 'approve' | 'reject'; comment?: string }
  ) =>
    apiRequest<{ approval: PlaybookApprovalItem }>(
      `/api/v1/playbooks/approvals/${encodeURIComponent(approvalId)}/decide`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),

  // ==================== Alert & Incident Hub (v5.0) ====================
  listAlerts: (params?: {
    status?: string;
    severity?: string;
    source?: string;
    incident_id?: string;
    q?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.status) qs.set('status', params.status);
    if (params?.severity) qs.set('severity', params.severity);
    if (params?.source) qs.set('source', params.source);
    if (params?.incident_id) qs.set('incident_id', params.incident_id);
    if (params?.q) qs.set('q', params.q);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<{ items: AlertItem[]; summary: AlertSummaryStats }>(
      `/api/v1/alerts${suffix}`
    );
  },
  createAlert: (payload: {
    title: string;
    description?: string;
    source?: string;
    severity?: string;
    rule_id?: string;
    rule_name?: string;
    asset?: string;
    src_ip?: string;
    dst_ip?: string;
    mitre_tactic?: string;
    mitre_technique?: string;
    fingerprint?: string;
    raw_payload?: Record<string, unknown>;
    auto_promote?: boolean;
  }) =>
    apiRequest<{ alert: AlertItem; folded: boolean; incident?: IncidentItem | null }>(
      '/api/v1/alerts',
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  patchAlert: (alertId: string, payload: { status?: string; severity?: string }) =>
    apiRequest<{ alert: AlertItem }>(`/api/v1/alerts/${encodeURIComponent(alertId)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  promoteAlert: (
    alertId: string,
    payload?: { target_incident_id?: string; title?: string; category?: string }
  ) =>
    apiRequest<{ incident: IncidentItem; alert: AlertItem }>(
      `/api/v1/alerts/${encodeURIComponent(alertId)}/promote`,
      { method: 'POST', body: JSON.stringify(payload || {}) }
    ),
  batchAlerts: (payload: {
    alert_ids: string[];
    action: 'suppress' | 'activate' | 'promote_new' | 'merge';
    target_incident_id?: string;
    title?: string;
    category?: string;
  }) =>
    apiRequest<AlertBatchResponse>('/api/v1/alerts/batch', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  listIncidents: (params?: {
    status?: string;
    severity?: string;
    verdict?: string;
    q?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    if (params?.status) qs.set('status', params.status);
    if (params?.severity) qs.set('severity', params.severity);
    if (params?.verdict) qs.set('verdict', params.verdict);
    if (params?.q) qs.set('q', params.q);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiRequest<{ items: IncidentItem[]; summary: IncidentSummaryStats }>(
      `/api/v1/incidents${suffix}`
    );
  },
  findIncidentsByArtifact: (params: {
    value: string;
    artifact_type?: string;
    exclude_incident_id?: string;
    limit?: number;
  }) => {
    const qs = new URLSearchParams();
    qs.set('value', params.value);
    if (params.artifact_type) qs.set('artifact_type', params.artifact_type);
    if (params.exclude_incident_id) qs.set('exclude_incident_id', params.exclude_incident_id);
    if (params.limit) qs.set('limit', String(params.limit));
    return apiRequest<{
      value: string;
      normalized_value: string;
      total: number;
      items: ArtifactRelatedIncidentItem[];
    }>(`/api/v1/incidents/by-artifact?${qs.toString()}`);
  },
  batchIncidents: (payload: {
    incident_ids: string[];
    action: 'close' | 'false_positive' | 'reopen' | 'set_status';
    status?: string;
    resolution_summary?: string;
  }) =>
    apiRequest<IncidentBatchResponse>('/api/v1/incidents/batch', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  createIncident: (payload: {
    title: string;
    summary?: string;
    category?: string;
    severity?: string;
    source_type?: string;
    source_id?: string;
    affected_assets?: string[];
    tags?: string[];
  }) =>
    apiRequest<{ incident: IncidentItem }>('/api/v1/incidents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getIncidentDetail: (incidentId: string) =>
    apiRequest<IncidentDetailPayload>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}`
    ),
  patchIncident: (
    incidentId: string,
    payload: {
      title?: string;
      summary?: string;
      status?: string;
      severity?: string;
      priority?: string;
      category?: string;
      assignee?: string;
      resolution_summary?: string;
      tags?: string[];
    }
  ) =>
    apiRequest<{ incident: IncidentItem }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}`,
      { method: 'PATCH', body: JSON.stringify(payload) }
    ),
  addIncidentComment: (incidentId: string, content: string) =>
    apiRequest<{ timeline_entry: IncidentTimelineItem; extracted_iocs_added: number }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/comments`,
      { method: 'POST', body: JSON.stringify({ content }) }
    ),
  addIncidentNote: (incidentId: string, payload: IncidentFollowupNotePayload) =>
    apiRequest<{ timeline_entry: IncidentTimelineItem; extracted_iocs_added: number }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/notes`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  upsertIncidentArtifacts: (
    incidentId: string,
    artifacts: Array<{
      artifact_type: string;
      value: string;
      reputation?: string;
      source?: string;
    }>
  ) =>
    apiRequest<{ added: number; items: IncidentArtifactItem[] }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/artifacts`,
      { method: 'POST', body: JSON.stringify({ artifacts }) }
    ),
  updateIncidentVerdict: (
    incidentId: string,
    payload: {
      verdict: string;
      confidence?: number;
      recommended_severity?: string;
      summary: string;
      evidence?: string[];
      recommended_actions?: string[];
    }
  ) =>
    apiRequest<{ incident: IncidentItem }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/verdict`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  triggerIncidentTriage: (
    incidentId: string,
    payload: { mode: 'single' | 'swarm'; agent?: string; note?: string }
  ) =>
    apiRequest<{
      mode: 'single' | 'swarm';
      task?: SingleTaskRunItem;
      swarm?: SwarmListItem;
      link: IncidentLinkItem;
    }>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/actions/triage`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  triggerIncidentPlaybook: (
    incidentId: string,
    payload: {
      playbook_id: string;
      variables?: Record<string, unknown>;
      selected_iocs?: string[];
    }
  ) =>
    apiRequest<{ run: PlaybookRunItem; link: IncidentLinkItem }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/actions/run-playbook`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  archiveIncidentToKb: (incidentId: string, kb_id = 'kb-soc-runbooks') =>
    apiRequest<{ document: Record<string, unknown>; link: IncidentLinkItem }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/actions/archive-kb`,
      { method: 'POST', body: JSON.stringify({ kb_id }) }
    ),
  enrichIncidentArtifacts: (
    incidentId: string,
    payload?: { artifact_ids?: string[]; value?: string; artifact_type?: string }
  ) =>
    apiRequest<import('../types').IncidentEnrichResponse>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/artifacts/enrich`,
      { method: 'POST', body: JSON.stringify(payload || {}) }
    ),
  createIncidentTask: (
    incidentId: string,
    payload: {
      title: string;
      priority?: string;
      status?: string;
      assignee?: string;
      playbook_id?: string;
      notes?: string;
    }
  ) =>
    apiRequest<{ task: import('../types').IncidentTaskItem }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/tasks`,
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  patchIncidentTask: (
    incidentId: string,
    taskId: string,
    payload: {
      title?: string;
      status?: string;
      priority?: string;
      assignee?: string;
      playbook_id?: string | null;
      notes?: string;
    }
  ) =>
    apiRequest<{ task: import('../types').IncidentTaskItem }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/tasks/${encodeURIComponent(taskId)}`,
      { method: 'PATCH', body: JSON.stringify(payload) }
    ),
  deleteIncidentTask: (incidentId: string, taskId: string) =>
    apiRequest<{ deleted: boolean; id: string; incident_id: string }>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/tasks/${encodeURIComponent(taskId)}`,
      { method: 'DELETE' }
    ),
  executeIncidentCommand: (incidentId: string, command_text: string) =>
    apiRequest<import('../types').IncidentCommandResponse>(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/commands`,
      { method: 'POST', body: JSON.stringify({ command_text }) }
    ),
  listLookupTables: () =>
    apiRequest<{ items: import('../types').LookupTableItem[]; total: number }>(
      '/api/v1/incidents/lookup-tables'
    ),
  createLookupTable: (payload: {
    name: string;
    description?: string;
    key_type?: string;
    entries: Array<{ value: string; note?: string; tag?: string }>;
  }) =>
    apiRequest<{ table: import('../types').LookupTableItem }>(
      '/api/v1/incidents/lookup-tables',
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  patchLookupTable: (
    tableId: string,
    payload: {
      name?: string;
      description?: string;
      key_type?: string;
      entries?: Array<{ value: string; note?: string; tag?: string }>;
    }
  ) =>
    apiRequest<{ table: import('../types').LookupTableItem }>(
      `/api/v1/incidents/lookup-tables/${encodeURIComponent(tableId)}`,
      { method: 'PATCH', body: JSON.stringify(payload) }
    ),
  deleteLookupTable: (tableId: string) =>
    apiRequest<{ deleted: boolean; id: string }>(
      `/api/v1/incidents/lookup-tables/${encodeURIComponent(tableId)}`,
      { method: 'DELETE' }
    ),
  listAutomationRules: () =>
    apiRequest<{ items: import('../types').AutomationRuleItem[]; total: number }>(
      '/api/v1/incidents/automation-rules'
    ),
  createAutomationRule: (payload: {
    name: string;
    description?: string;
    event_type: string;
    enabled?: boolean;
    priority?: number;
    conditions: Array<{ field: string; op: string; value: unknown }>;
    actions: Array<{ type: string; value?: unknown }>;
  }) =>
    apiRequest<{ rule: import('../types').AutomationRuleItem }>(
      '/api/v1/incidents/automation-rules',
      { method: 'POST', body: JSON.stringify(payload) }
    ),
  patchAutomationRule: (
    ruleId: string,
    payload: {
      name?: string;
      description?: string;
      event_type?: string;
      enabled?: boolean;
      priority?: number;
      conditions?: Array<{ field: string; op: string; value: unknown }>;
      actions?: Array<{ type: string; value?: unknown }>;
    }
  ) =>
    apiRequest<{ rule: import('../types').AutomationRuleItem }>(
      `/api/v1/incidents/automation-rules/${encodeURIComponent(ruleId)}`,
      { method: 'PATCH', body: JSON.stringify(payload) }
    ),
  deleteAutomationRule: (ruleId: string) =>
    apiRequest<{ deleted: boolean; id: string }>(
      `/api/v1/incidents/automation-rules/${encodeURIComponent(ruleId)}`,
      { method: 'DELETE' }
    ),
  testAutomationRule: (ruleId: string, sample_payload: Record<string, unknown>) =>
    apiRequest<import('../types').AutomationRuleTestResponse>(
      `/api/v1/incidents/automation-rules/${encodeURIComponent(ruleId)}/test`,
      { method: 'POST', body: JSON.stringify({ sample_payload }) }
    ),
  getIncidentMetrics: () =>
    apiRequest<import('../types').IncidentMetricsPayload>('/api/v1/incidents/metrics'),
};

export function buildPlaybookRunWsUrl(runId: string, afterSeq = 0): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}/ws/v1/playbooks/runs/${encodeURIComponent(runId)}?after_seq=${afterSeq}`;
}



