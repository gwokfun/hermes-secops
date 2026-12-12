<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue';
import { buildPlaybookRunWsUrl, platformApi } from '../../api/endpoints';
import type {
  PendingPlaybookLaunch,
  PlaybookApprovalItem,
  PlaybookCapabilitiesPayload,
  PlaybookDSL,
  PlaybookItem,
  PlaybookRunItem,
  PlaybookStepLogItem,
  PlaybookVersionItem,
} from '../../types';
import PlaybookCanvasEditor from './PlaybookCanvasEditor.vue';

const props = defineProps<{
  pendingLaunch?: PendingPlaybookLaunch | null;
}>();

const emit = defineEmits<{
  (e: 'consumed-launch'): void;
}>();

const activeTab = ref<'studio' | 'runs' | 'approvals'>('studio');
const capabilities = ref<PlaybookCapabilitiesPayload | null>(null);
const playbooks = ref<PlaybookItem[]>([]);
const selectedPlaybookId = ref<string>('tpl-pb-high-risk-triage');
const currentPlaybook = ref<PlaybookItem | null>(null);
const versions = ref<PlaybookVersionItem[]>([]);

// Editable metadata & DSL
const editName = ref<string>('');
const editCategory = ref<string>('事件处置');
const editDescription = ref<string>('');
const editDsl = ref<PlaybookDSL>({
  schema_version: '1.0',
  variables: [],
  nodes: [],
  edges: [],
});

const aiPrompt = ref<string>('');
const aiAgent = ref<string>('incident-triage');
const aiGenerating = ref<boolean>(false);
const saving = ref<boolean>(false);
const publishing = ref<boolean>(false);
const running = ref<boolean>(false);
const bannerMessage = ref<{ type: 'ok' | 'err' | 'info'; text: string } | null>(null);

// Run variables modal / drawer
const showRunModal = ref<boolean>(false);
const runVariablesJson = ref<string>('{\n  "host": "prod-app-07.corp.local",\n  "ioc": "185.220.101.42"\n}');

// Runs & live step monitor
const runs = ref<PlaybookRunItem[]>([]);
const selectedRunId = ref<string | null>(null);
const selectedRun = ref<PlaybookRunItem | null>(null);
const selectedRunSteps = ref<PlaybookStepLogItem[]>([]);
const selectedRunApprovals = ref<PlaybookApprovalItem[]>([]);
const forkStartStep = ref<number>(1);
let runWs: WebSocket | null = null;

// Approvals inbox
const approvals = ref<PlaybookApprovalItem[]>([]);
const approvalFilter = ref<'pending' | 'all'>('pending');
const decisionComments = ref<Record<string, string>>({});
const decidingId = ref<string | null>(null);

const pendingApprovalsCount = computed(
  () => approvals.value.filter((a) => a.status === 'pending').length
);

function setBanner(type: 'ok' | 'err' | 'info', text: string) {
  bannerMessage.value = { type, text };
  setTimeout(() => {
    if (bannerMessage.value?.text === text) {
      bannerMessage.value = null;
    }
  }, 6000);
}

function cloneDsl(dsl: PlaybookDSL): PlaybookDSL {
  return JSON.parse(JSON.stringify(dsl)) as PlaybookDSL;
}

async function loadInitialData() {
  try {
    const [capRes, pbRes, runRes, aprRes] = await Promise.all([
      platformApi.getPlaybookCapabilities(),
      platformApi.listPlaybooks(),
      platformApi.listPlaybookRuns({ limit: 40 }),
      platformApi.listPlaybookApprovals(),
    ]);
    capabilities.value = capRes;
    playbooks.value = pbRes.items || [];
    runs.value = runRes.items || [];
    approvals.value = aprRes.items || [];

    if (playbooks.value.length > 0 && !currentPlaybook.value) {
      const target =
        playbooks.value.find((p) => p.id === selectedPlaybookId.value) ||
        playbooks.value[0];
      await selectPlaybook(target.id);
    }
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : '加载剧本编排数据失败');
  }
}

async function selectPlaybook(playbookId: string) {
  try {
    selectedPlaybookId.value = playbookId;
    const res = await platformApi.getPlaybook(playbookId);
    currentPlaybook.value = res.playbook;
    versions.value = res.versions || [];
    editName.value = res.playbook.name;
    editCategory.value = res.playbook.category;
    editDescription.value = res.playbook.description;
    editDsl.value = cloneDsl(res.playbook.dsl);

    const defaultVars: Record<string, unknown> = {};
    for (const v of res.playbook.dsl.variables || []) {
      defaultVars[v.key] = v.default_value ?? '';
    }
    if (Object.keys(defaultVars).length > 0) {
      runVariablesJson.value = JSON.stringify(defaultVars, null, 2);
    }
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : '加载剧本详情失败');
  }
}

function startBlankPlaybook() {
  currentPlaybook.value = null;
  selectedPlaybookId.value = '';
  editName.value = '新建 SOC 自动化处置剧本';
  editCategory.value = '事件处置';
  editDescription.value = '基于 DBOS Transact 编排的自动化研判与响应闭环剧本';
  editDsl.value = {
    schema_version: '1.0',
    variables: [
      { key: 'host', label: '告警主机', type: 'string', required: true, default_value: 'prod-app-07.corp.local' },
      { key: 'ioc', label: '可疑 IOC', type: 'string', required: true, default_value: '185.220.101.42' },
    ],
    nodes: [
      {
        id: 'n_trigger',
        type: 'trigger_manual',
        label: '手动/告警触发',
        position: { x: 60, y: 160 },
        config: {},
      },
      {
        id: 'n_triage',
        type: 'agent_single',
        label: 'Agno 告警研判',
        position: { x: 320, y: 160 },
        config: {
          agent: 'incident-triage',
          prompt_template: '请研判主机 {{vars.host}} 与 IOC {{vars.ioc}} 的关联告警并输出处置建议。',
          timeout_sec: 120,
        },
      },
    ],
    edges: [
      { id: 'e-n_trigger-n_triage', source: 'n_trigger', target: 'n_triage', source_handle: 'default' },
    ],
  };
}

async function handleValidateDsl() {
  try {
    const res = await platformApi.validatePlaybookDsl(editDsl.value);
    if (res.valid) {
      setBanner('ok', 'DAG 拓扑与节点引用校验通过（无环路、触发器与条件表达式合法）');
    } else {
      setBanner('err', `拓扑校验未通过：${res.errors.join('；')}`);
    }
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : '校验请求失败');
  }
}

async function handleSavePlaybook() {
  if (!editName.value.trim()) {
    setBanner('err', '请填写剧本名称');
    return;
  }
  saving.value = true;
  try {
    if (currentPlaybook.value && selectedPlaybookId.value) {
      const res = await platformApi.updatePlaybook(selectedPlaybookId.value, {
        name: editName.value.trim(),
        category: editCategory.value,
        description: editDescription.value,
        dsl: editDsl.value,
      });
      currentPlaybook.value = res.playbook;
    } else {
      const res = await platformApi.createPlaybook({
        name: editName.value.trim(),
        category: editCategory.value,
        description: editDescription.value,
        status: 'draft',
        dsl: editDsl.value,
      });
      currentPlaybook.value = res.playbook;
      selectedPlaybookId.value = res.playbook.id;
    }
    const listRes = await platformApi.listPlaybooks();
    playbooks.value = listRes.items || [];
    setBanner('ok', `剧本「${currentPlaybook.value.name}」已保存`);
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : '保存剧本失败');
  } finally {
    saving.value = false;
  }
}

async function handlePublishPlaybook() {
  if (!selectedPlaybookId.value) {
    await handleSavePlaybook();
  }
  if (!selectedPlaybookId.value) return;
  publishing.value = true;
  try {
    await platformApi.updatePlaybook(selectedPlaybookId.value, {
      name: editName.value.trim(),
      category: editCategory.value,
      description: editDescription.value,
      dsl: editDsl.value,
    });
    const res = await platformApi.publishPlaybook(
      selectedPlaybookId.value,
      `控制台发布 v${(currentPlaybook.value?.current_version || 1) + 1}`
    );
    currentPlaybook.value = res.playbook;
    const verRes = await platformApi.listPlaybookVersions(selectedPlaybookId.value);
    versions.value = verRes.items || [];
    const listRes = await platformApi.listPlaybooks();
    playbooks.value = listRes.items || [];
    setBanner('ok', `已发布版本 v${res.playbook.current_version}`);
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : '发布剧本失败');
  } finally {
    publishing.value = false;
  }
}

async function handleAiGeneratePlaybook() {
  if (!aiPrompt.value.trim()) {
    setBanner('err', '请输入自然语言剧本编排需求');
    return;
  }
  aiGenerating.value = true;
  try {
    const res = await platformApi.aiAssistPlaybook({
      prompt: aiPrompt.value.trim(),
      agent: aiAgent.value,
      current_dsl: editDsl.value.nodes.length > 0 ? editDsl.value : null,
      playbook_id: selectedPlaybookId.value || null,
      auto_save: false,
    });
    editName.value = res.name || editName.value;
    editCategory.value = res.category || editCategory.value;
    editDescription.value = res.description || editDescription.value;
    editDsl.value = cloneDsl(res.dsl);
    setBanner('ok', res.explanation || 'AI 智能体已生成剧本 DAG 拓扑');
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : 'AI 剧本编排失败');
  } finally {
    aiGenerating.value = false;
  }
}

async function handleExecutePlaybook() {
  if (!selectedPlaybookId.value) {
    await handleSavePlaybook();
  }
  if (!selectedPlaybookId.value) return;
  let parsedVars: Record<string, unknown> = {};
  try {
    parsedVars = JSON.parse(runVariablesJson.value || '{}');
  } catch {
    setBanner('err', '输入变量 JSON 格式不合法');
    return;
  }
  running.value = true;
  try {
    const res = await platformApi.runPlaybook(selectedPlaybookId.value, {
      variables: parsedVars,
      trigger_source: 'manual',
    });
    showRunModal.value = false;
    activeTab.value = 'runs';
    await refreshRunsAndApprovals();
    await openRunDetail(res.run.id);
    setBanner('ok', `已启动 DBOS 持久化剧本实例 ${res.run.id}`);
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : '启动剧本运行失败');
  } finally {
    running.value = false;
  }
}

async function refreshRunsAndApprovals() {
  const [runRes, aprRes] = await Promise.all([
    platformApi.listPlaybookRuns({ limit: 40 }),
    platformApi.listPlaybookApprovals(),
  ]);
  runs.value = runRes.items || [];
  approvals.value = aprRes.items || [];
}

function closeRunWs() {
  if (runWs) {
    try {
      runWs.close();
    } catch {
      // ignore
    }
    runWs = null;
  }
}

async function openRunDetail(runId: string) {
  selectedRunId.value = runId;
  try {
    const detail = await platformApi.getPlaybookRunDetail(runId);
    selectedRun.value = detail.run;
    selectedRunSteps.value = detail.steps || [];
    selectedRunApprovals.value = detail.approvals || [];

    // Ensure matching playbook DSL is loaded for visual highlighting
    if (currentPlaybook.value?.id !== detail.run.playbook_id) {
      await selectPlaybook(detail.run.playbook_id);
    }

    closeRunWs();
    const afterSeq = selectedRunSteps.value.reduce((m, s) => Math.max(m, s.step_seq), 0);
    runWs = new WebSocket(buildPlaybookRunWsUrl(runId, afterSeq));
    runWs.onmessage = async (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type && msg.type !== 'ping') {
          const fresh = await platformApi.getPlaybookRunDetail(runId);
          selectedRun.value = fresh.run;
          selectedRunSteps.value = fresh.steps || [];
          selectedRunApprovals.value = fresh.approvals || [];
          await refreshRunsAndApprovals();
        }
      } catch {
        // ignore parse error
      }
    };
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : '加载运行详情失败');
  }
}

async function handleForkRun() {
  if (!selectedRun.value) return;
  try {
    const res = await platformApi.forkPlaybookRun(selectedRun.value.id, forkStartStep.value);
    setBanner('ok', `已从步骤 #${forkStartStep.value} 分叉重放新实例 ${res.run.id}`);
    await refreshRunsAndApprovals();
    await openRunDetail(res.run.id);
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : '断点分叉重放失败');
  }
}

async function handleCancelRun() {
  if (!selectedRun.value) return;
  try {
    const res = await platformApi.cancelPlaybookRun(selectedRun.value.id);
    selectedRun.value = res.run;
    await refreshRunsAndApprovals();
    setBanner('info', `运行实例 ${res.run.id} 已取消`);
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : '取消运行失败');
  }
}

async function handleDecideApproval(approval: PlaybookApprovalItem, decision: 'approve' | 'reject') {
  decidingId.value = approval.id;
  try {
    const comment = decisionComments.value[approval.id] || '';
    await platformApi.decidePlaybookApproval(approval.id, { decision, comment });
    setBanner(
      'ok',
      `审批单 ${approval.id} 已${decision === 'approve' ? '批准放行' : '驳回阻断'}，DBOS 工作流已精确唤醒`
    );
    await refreshRunsAndApprovals();
    if (selectedRunId.value === approval.run_id) {
      const fresh = await platformApi.getPlaybookRunDetail(approval.run_id);
      selectedRun.value = fresh.run;
      selectedRunSteps.value = fresh.steps || [];
      selectedRunApprovals.value = fresh.approvals || [];
    }
  } catch (err) {
    setBanner('err', err instanceof Error ? err.message : '提交审批决策失败');
  } finally {
    decidingId.value = null;
  }
}

watch(
  () => props.pendingLaunch,
  async (launch) => {
    if (!launch) return;
    if (launch.action === 'ai-draft' && launch.draftDsl) {
      activeTab.value = 'studio';
      currentPlaybook.value = null;
      selectedPlaybookId.value = launch.playbookId || '';
      editName.value = launch.draftName || '对话转剧本草稿';
      editCategory.value = launch.draftCategory || '事件处置';
      editDescription.value = launch.draftDescription || '';
      editDsl.value = cloneDsl(launch.draftDsl);
      setBanner('ok', '已从对话工作台载入 AI 编排剧本草稿，可直接在画布调整或保存运行');
    } else if (launch.action === 'run-detail' && launch.runId) {
      activeTab.value = 'runs';
      await openRunDetail(launch.runId);
    } else if (launch.action === 'approvals') {
      activeTab.value = 'approvals';
      await refreshRunsAndApprovals();
    } else if (launch.playbookId) {
      activeTab.value = 'studio';
      await selectPlaybook(launch.playbookId);
    }
    emit('consumed-launch');
  },
  { immediate: true }
);

onMounted(async () => {
  await loadInitialData();
});

onBeforeUnmount(() => {
  closeRunWs();
});
</script>

<template>
  <div class="space-y-4" data-testid="playbook-studio-view">
    <!-- Top Header & Sub-Navigation -->
    <div class="bg-white border border-slate-200 rounded-xl p-4 shadow-xs">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div class="flex items-center gap-2">
            <h1 class="text-base font-bold text-slate-900">
              SOAR 剧本编排工作台
            </h1>
            <span class="text-xs px-2 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200 font-medium">
              DBOS Transact v4.0 · 持久化状态机
            </span>
          </div>
          <p class="text-xs text-slate-500 mt-0.5">
            支持常规逻辑节点、自定义工具节点、Agno 单智能体 / Swarm 协同节点、人机审批休眠唤醒与断点分叉重放
          </p>
        </div>

        <div class="flex items-center gap-2">
          <button
            type="button"
            data-testid="playbook-tab-studio"
            class="px-3 py-1.5 rounded-lg text-xs font-medium border transition"
            :class="
              activeTab === 'studio'
                ? 'bg-slate-900 text-white border-slate-900'
                : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
            "
            @click="activeTab = 'studio'"
          >
            可视化画布编排 ({{ playbooks.length }})
          </button>
          <button
            type="button"
            data-testid="playbook-tab-runs"
            class="px-3 py-1.5 rounded-lg text-xs font-medium border transition"
            :class="
              activeTab === 'runs'
                ? 'bg-slate-900 text-white border-slate-900'
                : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
            "
            @click="
              activeTab = 'runs';
              refreshRunsAndApprovals();
            "
          >
            持久化运行监控 ({{ runs.length }})
          </button>
          <button
            type="button"
            data-testid="playbook-tab-approvals"
            class="px-3 py-1.5 rounded-lg text-xs font-medium border transition flex items-center gap-1.5"
            :class="
              activeTab === 'approvals'
                ? 'bg-slate-900 text-white border-slate-900'
                : 'bg-white text-slate-700 border-slate-200 hover:bg-slate-50'
            "
            @click="
              activeTab = 'approvals';
              refreshRunsAndApprovals();
            "
          >
            <span>人机协同审批收件箱</span>
            <span
              v-if="pendingApprovalsCount > 0"
              data-testid="pending-approvals-badge"
              class="px-1.5 py-0.2 rounded-full text-[11px] bg-amber-500 text-white font-bold"
            >
              {{ pendingApprovalsCount }}
            </span>
          </button>
        </div>
      </div>

      <!-- Status Banner -->
      <div
        v-if="bannerMessage"
        data-testid="playbook-status-banner"
        class="mt-3 px-3 py-2 rounded-lg text-xs flex items-center justify-between border"
        :class="{
          'bg-emerald-50 border-emerald-200 text-emerald-800': bannerMessage.type === 'ok',
          'bg-rose-50 border-rose-200 text-rose-800': bannerMessage.type === 'err',
          'bg-blue-50 border-blue-200 text-blue-800': bannerMessage.type === 'info',
        }"
      >
        <span>{{ bannerMessage.text }}</span>
        <button type="button" class="text-xs underline ml-3" @click="bannerMessage = null">
          关闭
        </button>
      </div>
    </div>

    <!-- TAB 1: Visual Studio -->
    <template v-if="activeTab === 'studio'">
      <!-- Playbook Selector & Action Toolbar -->
      <div class="bg-white border border-slate-200 rounded-xl p-3.5 space-y-3">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex flex-wrap items-center gap-2">
            <select
              :value="selectedPlaybookId"
              data-testid="playbook-selector"
              class="px-3 py-1.5 border border-slate-300 rounded-lg text-xs bg-white font-medium"
              @change="selectPlaybook(($event.target as HTMLSelectElement).value)"
            >
              <option value="" disabled>选择已有剧本模板...</option>
              <option v-for="pb in playbooks" :key="pb.id" :value="pb.id">
                {{ pb.is_builtin ? '[内置] ' : '' }}{{ pb.name }} (v{{ pb.current_version }} · {{ pb.node_count }} 节点)
              </option>
            </select>
            <button
              type="button"
              data-testid="new-playbook-btn"
              class="px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs text-slate-700 hover:bg-slate-50"
              @click="startBlankPlaybook"
            >
              + 新建空白剧本
            </button>
            <input
              v-model="editName"
              type="text"
              data-testid="playbook-name-input"
              placeholder="剧本名称"
              class="px-3 py-1.5 border border-slate-300 rounded-lg text-xs w-60 font-medium"
            />
            <input
              v-model="editCategory"
              type="text"
              placeholder="分类"
              class="px-2.5 py-1.5 border border-slate-300 rounded-lg text-xs w-28"
            />
          </div>

          <div class="flex items-center gap-2">
            <button
              type="button"
              data-testid="validate-playbook-btn"
              class="px-3 py-1.5 rounded-lg border border-slate-300 text-xs text-slate-700 hover:bg-slate-50"
              @click="handleValidateDsl"
            >
              DAG 拓扑校验
            </button>
            <button
              type="button"
              data-testid="save-playbook-btn"
              :disabled="saving"
              class="px-3 py-1.5 rounded-lg border border-blue-600 text-blue-700 bg-blue-50 hover:bg-blue-100 text-xs font-medium"
              @click="handleSavePlaybook"
            >
              {{ saving ? '保存中...' : '保存草稿' }}
            </button>
            <button
              type="button"
              data-testid="publish-playbook-btn"
              :disabled="publishing"
              class="px-3 py-1.5 rounded-lg bg-slate-800 text-white hover:bg-slate-700 text-xs font-medium"
              @click="handlePublishPlaybook"
            >
              {{ publishing ? '发布中...' : '发布新版本' }}
            </button>
            <button
              type="button"
              data-testid="open-run-modal-btn"
              class="px-3.5 py-1.5 rounded-lg bg-blue-600 text-white hover:bg-blue-700 text-xs font-semibold shadow-xs"
              @click="showRunModal = true"
            >
              ▶ 立即运行剧本
            </button>
          </div>
        </div>

        <!-- Natural Language AI Co-Pilot Bar -->
        <div class="flex items-center gap-2 pt-2 border-t border-slate-100">
          <span class="text-xs font-semibold text-violet-700 whitespace-nowrap">
            ✨ 智能体自然语言编排：
          </span>
          <select
            v-model="aiAgent"
            class="px-2 py-1.5 border border-slate-300 rounded-lg text-xs bg-white"
          >
            <option value="incident-triage">incident-triage</option>
            <option value="sec-product-ops">sec-product-ops</option>
            <option value="biz-consult">biz-consult</option>
          </select>
          <input
            v-model="aiPrompt"
            type="text"
            data-testid="playbook-ai-prompt-input"
            placeholder="描述剧本需求，例如：收到高危告警后并行查 SIEM 与情报，调用 incident-triage 研判，置信度 >= 0.85 时发起人工审批并封禁 IP..."
            class="flex-1 px-3 py-1.5 border border-slate-300 rounded-lg text-xs"
            @keyup.enter="handleAiGeneratePlaybook"
          />
          <button
            type="button"
            data-testid="playbook-ai-generate-btn"
            :disabled="aiGenerating"
            class="px-3 py-1.5 rounded-lg bg-violet-600 text-white hover:bg-violet-700 text-xs font-medium whitespace-nowrap"
            @click="handleAiGeneratePlaybook"
          >
            {{ aiGenerating ? 'AI 编排中...' : 'AI 生成 / 增量改图' }}
          </button>
        </div>
      </div>

      <!-- Vue Flow Canvas Editor -->
      <PlaybookCanvasEditor
        v-model:dsl="editDsl"
        :capabilities="capabilities"
      />
    </template>

    <!-- TAB 2: Durable Runs & Step Replay -->
    <template v-else-if="activeTab === 'runs'">
      <div class="grid grid-cols-12 gap-4">
        <!-- Left Runs List -->
        <div class="col-span-4 bg-white border border-slate-200 rounded-xl p-3 space-y-2 max-h-[640px] overflow-y-auto">
          <div class="flex items-center justify-between pb-2 border-b border-slate-100">
            <span class="text-xs font-semibold text-slate-800">DBOS 剧本运行实例</span>
            <button
              type="button"
              class="text-xs text-blue-600 hover:underline"
              @click="refreshRunsAndApprovals"
            >
              刷新
            </button>
          </div>
          <div
            v-for="r in runs"
            :key="r.id"
            :data-testid="`playbook-run-card-${r.id}`"
            class="p-2.5 rounded-lg border cursor-pointer transition"
            :class="
              selectedRunId === r.id
                ? 'border-blue-600 bg-blue-50/40'
                : 'border-slate-200 hover:bg-slate-50'
            "
            @click="openRunDetail(r.id)"
          >
            <div class="flex items-center justify-between">
              <span class="text-xs font-semibold text-slate-900 truncate">
                {{ r.playbook_name }}
              </span>
              <span
                class="text-[11px] px-2 py-0.5 rounded font-semibold"
                :class="{
                  'bg-emerald-100 text-emerald-800': r.status === 'succeeded',
                  'bg-blue-100 text-blue-800': r.status === 'running' || r.status === 'queued',
                  'bg-amber-100 text-amber-800': r.status === 'waiting_approval',
                  'bg-rose-100 text-rose-800': r.status === 'failed' || r.status === 'cancelled',
                }"
              >
                {{ r.status === 'waiting_approval' ? '挂起待审批' : r.status }}
              </span>
            </div>
            <div class="text-[11px] font-mono text-slate-500 mt-1 flex items-center justify-between">
              <span>{{ r.id }} · v{{ r.version }}</span>
              <span>{{ r.started_at }}</span>
            </div>
            <div
              v-if="r.forked_from_run_id"
              class="text-[11px] text-violet-700 mt-1 font-mono"
            >
              ⑂ 分叉自 {{ r.forked_from_run_id }} (Step #{{ r.forked_from_step }})
            </div>
          </div>
          <div v-if="runs.length === 0" class="text-xs text-slate-400 py-10 text-center">
            暂无剧本运行记录
          </div>
        </div>

        <!-- Right Run Step Timeline + Visual Highlight Canvas -->
        <div class="col-span-8 space-y-3">
          <template v-if="selectedRun">
            <div class="bg-white border border-slate-200 rounded-xl p-3.5">
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div class="flex items-center gap-2">
                    <span class="text-sm font-bold text-slate-900">
                      {{ selectedRun.playbook_name }}
                    </span>
                    <span class="text-xs font-mono text-slate-500">
                      {{ selectedRun.id }}
                    </span>
                    <span
                      class="text-xs px-2 py-0.5 rounded font-semibold"
                      :class="{
                        'bg-emerald-100 text-emerald-800': selectedRun.status === 'succeeded',
                        'bg-amber-100 text-amber-800': selectedRun.status === 'waiting_approval',
                        'bg-blue-100 text-blue-800': selectedRun.status === 'running',
                        'bg-rose-100 text-rose-800': selectedRun.status === 'failed' || selectedRun.status === 'cancelled',
                      }"
                    >
                      {{ selectedRun.status }}
                    </span>
                  </div>
                  <div class="text-xs text-slate-500 mt-0.5">
                    触发方式：{{ selectedRun.trigger_source }} · 启动时间：{{ selectedRun.started_at }}
                  </div>
                </div>

                <!-- DBOS Fork Replay & Cancel Controls -->
                <div class="flex items-center gap-2">
                  <label class="text-xs text-slate-600">从步骤 #</label>
                  <input
                    v-model.number="forkStartStep"
                    type="number"
                    min="1"
                    :max="Math.max(1, selectedRunSteps.length)"
                    data-testid="fork-step-input"
                    class="w-14 px-2 py-1 border border-slate-300 rounded text-xs font-mono"
                  />
                  <button
                    type="button"
                    data-testid="fork-run-btn"
                    class="px-2.5 py-1 rounded bg-violet-600 text-white hover:bg-violet-700 text-xs font-medium"
                    @click="handleForkRun"
                  >
                    ⑂ DBOS 断点分叉重放
                  </button>
                  <button
                    v-if="selectedRun.status === 'running' || selectedRun.status === 'waiting_approval'"
                    type="button"
                    data-testid="cancel-run-btn"
                    class="px-2.5 py-1 rounded border border-rose-300 text-rose-700 hover:bg-rose-50 text-xs"
                    @click="handleCancelRun"
                  >
                    终止运行
                  </button>
                </div>
              </div>

              <!-- Step Checkpoints Pill Bar -->
              <div class="flex flex-wrap items-center gap-2 mt-3 pt-3 border-t border-slate-100">
                <div
                  v-for="step in selectedRunSteps"
                  :key="step.id"
                  :data-testid="`run-step-pill-${step.node_id}`"
                  class="px-2.5 py-1 rounded-md border text-xs flex items-center gap-1.5"
                  :class="{
                    'bg-emerald-50 border-emerald-200 text-emerald-800': step.status === 'succeeded',
                    'bg-amber-50 border-amber-300 text-amber-900 font-semibold': step.status === 'waiting_approval',
                    'bg-blue-50 border-blue-200 text-blue-800': step.status === 'running',
                    'bg-rose-50 border-rose-200 text-rose-800': step.status === 'failed',
                  }"
                >
                  <span class="font-mono text-[11px]">#{{ step.step_seq }}</span>
                  <span>{{ step.node_label }}</span>
                  <span class="text-[10px] opacity-75">({{ step.duration_ms }}ms)</span>
                </div>
              </div>
            </div>

            <PlaybookCanvasEditor
              :dsl="editDsl"
              :capabilities="capabilities"
              :step-logs="selectedRunSteps"
              :active-node-id="selectedRun.current_node_id"
              :readonly="true"
            />
          </template>
          <div
            v-else
            class="bg-white border border-slate-200 rounded-xl p-12 text-center text-xs text-slate-400"
          >
            选择左侧任一运行实例查看 DBOS 步骤检查点与实时画布高亮
          </div>
        </div>
      </div>
    </template>

    <!-- TAB 3: Human-in-the-Loop Approval Inbox -->
    <template v-else-if="activeTab === 'approvals'">
      <div class="bg-white border border-slate-200 rounded-xl p-4 space-y-3" data-testid="playbook-approvals-inbox">
        <div class="flex items-center justify-between">
          <div>
            <h2 class="text-sm font-bold text-slate-900">
              高危处置人机协同审批台 (DBOS.recv_async 零资源休眠挂起)
            </h2>
            <p class="text-xs text-slate-500">
              当剧本执行至人工审批网关时自动持久化上下文并释放工作线程；专家点击批准或驳回后通过 DBOS.send_async 精确唤醒对应事件流
            </p>
          </div>
          <div class="flex items-center gap-2">
            <button
              type="button"
              class="px-2.5 py-1 rounded text-xs border"
              :class="approvalFilter === 'pending' ? 'bg-slate-900 text-white' : 'bg-white text-slate-700'"
              @click="approvalFilter = 'pending'"
            >
              待审批 ({{ pendingApprovalsCount }})
            </button>
            <button
              type="button"
              class="px-2.5 py-1 rounded text-xs border"
              :class="approvalFilter === 'all' ? 'bg-slate-900 text-white' : 'bg-white text-slate-700'"
              @click="approvalFilter = 'all'"
            >
              全部记录 ({{ approvals.length }})
            </button>
          </div>
        </div>

        <div class="space-y-3">
          <div
            v-for="apr in approvals.filter((a) => approvalFilter === 'all' || a.status === 'pending')"
            :key="apr.id"
            :data-testid="`approval-card-${apr.id}`"
            class="p-4 rounded-xl border border-slate-200 bg-slate-50/60 space-y-2.5"
          >
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex items-center gap-2">
                <span
                  class="px-2 py-0.5 rounded text-xs font-semibold"
                  :class="{
                    'bg-amber-100 text-amber-800': apr.status === 'pending',
                    'bg-emerald-100 text-emerald-800': apr.status === 'approved',
                    'bg-rose-100 text-rose-800': apr.status === 'rejected',
                  }"
                >
                  {{ apr.status === 'pending' ? '待专家审批' : apr.status === 'approved' ? '已批准放行' : '已驳回阻断' }}
                </span>
                <span class="text-sm font-bold text-slate-900">
                  {{ apr.playbook_name }} · {{ apr.node_label }}
                </span>
                <span class="text-xs font-mono text-slate-500">
                  Run: {{ apr.run_id }}
                </span>
              </div>
              <span class="text-xs text-slate-500">
                创建时间：{{ apr.created_at }} · SLA：{{ apr.sla_timeout_sec }}s
              </span>
            </div>

            <div class="p-3 rounded-lg bg-white border border-amber-200 text-xs text-slate-800 font-medium">
              处置动作摘要：{{ apr.action_summary }}
            </div>

            <details class="text-xs">
              <summary class="cursor-pointer text-slate-600 hover:text-slate-900 font-medium">
                展开前置研判证据链与变量快照 (Evidence Context)
              </summary>
              <pre
                class="mt-1.5 p-2.5 rounded bg-slate-900 text-slate-100 text-[11px] font-mono overflow-x-auto max-h-48"
              >{{ JSON.stringify(apr.evidence, null, 2) }}</pre>
            </details>

            <div v-if="apr.status === 'pending'" class="flex items-center gap-2 pt-1">
              <input
                v-model="decisionComments[apr.id]"
                type="text"
                :data-testid="`approval-comment-${apr.id}`"
                placeholder="填写审批意见（如：已核实非核心账务批次，准予封禁隔离）..."
                class="flex-1 px-3 py-1.5 border border-slate-300 rounded-lg text-xs bg-white"
              />
              <button
                type="button"
                :data-testid="`approve-btn-${apr.id}`"
                :disabled="decidingId === apr.id"
                class="px-3.5 py-1.5 rounded-lg bg-emerald-600 text-white hover:bg-emerald-700 text-xs font-semibold"
                @click="handleDecideApproval(apr, 'approve')"
              >
                ✓ 批准并唤醒剧本
              </button>
              <button
                type="button"
                :data-testid="`reject-btn-${apr.id}`"
                :disabled="decidingId === apr.id"
                class="px-3.5 py-1.5 rounded-lg bg-rose-600 text-white hover:bg-rose-700 text-xs font-semibold"
                @click="handleDecideApproval(apr, 'reject')"
              >
                ✕ 驳回处置
              </button>
            </div>
            <div v-else class="text-xs text-slate-500">
              决策人：{{ apr.decided_by }} · 决策时间：{{ apr.decided_at }} · 意见：{{ apr.decision_comment || '无' }}
            </div>
          </div>

          <div
            v-if="approvals.filter((a) => approvalFilter === 'all' || a.status === 'pending').length === 0"
            class="py-12 text-center text-xs text-slate-400"
          >
            当前没有待处理的人机协同审批单
          </div>
        </div>
      </div>
    </template>

    <!-- Run Variables Modal -->
    <div
      v-if="showRunModal"
      class="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4"
      data-testid="playbook-run-modal"
    >
      <div class="bg-white rounded-xl border border-slate-200 max-w-lg w-full p-5 space-y-4 shadow-xl">
        <div class="flex items-center justify-between">
          <h3 class="text-sm font-bold text-slate-900">
            启动 DBOS 持久化剧本实例 · {{ editName }}
          </h3>
          <button
            type="button"
            class="text-xs text-slate-400 hover:text-slate-700"
            @click="showRunModal = false"
          >
            ✕
          </button>
        </div>
        <div>
          <label class="block text-xs font-medium text-slate-700 mb-1">
            输入参数 JSON (作为 <code class="text-blue-600">vars.*</code> 注入剧本上下文)
          </label>
          <textarea
            v-model="runVariablesJson"
            rows="6"
            data-testid="playbook-run-vars-textarea"
            class="w-full p-2.5 border border-slate-300 rounded-lg text-xs font-mono"
          />
        </div>
        <div class="flex items-center justify-end gap-2">
          <button
            type="button"
            class="px-3 py-1.5 rounded-lg border border-slate-300 text-xs text-slate-700"
            @click="showRunModal = false"
          >
            取消
          </button>
          <button
            type="button"
            data-testid="confirm-run-playbook-btn"
            :disabled="running"
            class="px-4 py-1.5 rounded-lg bg-blue-600 text-white hover:bg-blue-700 text-xs font-semibold"
            @click="handleExecutePlaybook"
          >
            {{ running ? '提交中...' : '立即启动运行' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
