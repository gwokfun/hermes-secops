<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import {
  AlertTriangle,
  Archive,
  ArrowLeft,
  Check,
  CheckCircle2,
  Clock,
  ExternalLink,
  FileText,
  GitBranch,
  Loader2,
  Pencil,
  RefreshCw,
  RotateCcw,
  Send,
  ShieldCheck,
  Square,
  Terminal,
  XCircle,
} from 'lucide-vue-next';
import { platformApi } from '../../api/endpoints';
import type {
  SwarmDetail,
  SwarmNodeItem,
  SwarmProfilePermissionItem,
  SwarmStatus,
} from '../../types';
import SwarmTopologyCanvas from './SwarmTopologyCanvas.vue';

const props = defineProps<{
  swarmId: string;
  canManage: boolean;
}>();

const emit = defineEmits<{
  (e: 'back'): void;
  (e: 'open-swarm', swarmId: string): void;
  (e: 'continue-swarm', swarm: SwarmDetail): void;
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
}>();

const activeTab = ref<'overview' | 'execution' | 'result'>('execution');
const inspectorTab = ref<'summary' | 'log' | 'runs' | 'clues'>('summary');
const clueFilterMode = ref<'all' | 'node'>('all');
const swarm = ref<SwarmDetail | null>(null);
const loading = ref(true);
const loadError = ref('');
const actionBusy = ref<string | null>(null);
const confirmCancel = ref(false);

// Inline rename
const editingTitle = ref(false);
const titleDraft = ref('');

// Selected node + log viewer
const selectedNodeId = ref<string>('');
const nodeLogContent = ref('');
const nodeLogTruncated = ref(false);
const loadingNodeLog = ref(false);
const loadedLogTaskId = ref('');

// Clue comment composer
const clueText = ref('');
const clueTargetMode = ref<'root' | 'selected'>('selected');
const postingClue = ref(false);

let pollTimer: number | null = null;

function isSafeExternalUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  const trimmed = url.trim();
  return (
    trimmed.startsWith('http://') ||
    trimmed.startsWith('https://') ||
    (trimmed.startsWith('/') && !trimmed.startsWith('//'))
  );
}

function statusLabel(status: SwarmStatus): string {
  const map: Record<SwarmStatus, string> = {
    queued: '排队中',
    running: '运行中',
    completed: '已完成',
    failed: '执行失败',
    cancelled: '已取消',
    archived: '已归档',
  };
  return map[status] || status;
}

function statusTone(status: SwarmStatus): string {
  switch (status) {
    case 'completed':
      return 'bg-emerald-50 text-emerald-700 border-emerald-200/80 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800/60';
    case 'running':
      return 'bg-blue-50 text-[#1476ff] border-blue-200/80 dark:bg-blue-950/40 dark:text-[#6ea8ff] dark:border-blue-800/60';
    case 'queued':
      return 'bg-amber-50 text-amber-700 border-amber-200/80 dark:bg-amber-950/40 dark:text-amber-300 dark:border-amber-800/60';
    case 'failed':
      return 'bg-rose-50 text-rose-700 border-rose-200/80 dark:bg-rose-950/40 dark:text-rose-300 dark:border-rose-800/60';
    case 'cancelled':
      return 'bg-slate-100 text-slate-600 border-slate-200 dark:bg-[#232836] dark:text-slate-300 dark:border-[#343b4d]';
    case 'archived':
      return 'bg-slate-100 text-slate-500 border-slate-200 dark:bg-[#1e222e] dark:text-slate-400 dark:border-[#2e3445]';
  }
}

function nodeStatusLabel(status: string): string {
  const map: Record<string, string> = {
    todo: '待就绪',
    ready: '待派发',
    running: '执行中',
    done: '已完成',
    blocked: '已阻塞',
    review: '待核验',
    archived: '已归档',
  };
  return map[status] || status;
}

function criterionStatusText(status: string): { label: string; cls: string } {
  if (status === 'satisfied') {
    return {
      label: '满足',
      cls: 'text-emerald-700 dark:text-emerald-400',
    };
  }
  if (status === 'unsatisfied') {
    return {
      label: '未满足',
      cls: 'text-rose-600 dark:text-rose-400',
    };
  }
  if (status === 'insufficient_evidence') {
    return {
      label: '证据不足',
      cls: 'text-amber-600 dark:text-amber-400',
    };
  }
  return {
    label: '待评估',
    cls: 'text-slate-400 dark:text-slate-500',
  };
}

function formatTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  });
}

const groupedNodes = computed(() => {
  const all = swarm.value?.nodes || [];
  return {
    root: all.filter((n) => n.role === 'root'),
    workers: all.filter((n) => n.role === 'worker'),
    verifiers: all.filter((n) => n.role === 'verifier'),
    synthesizers: all.filter((n) => n.role === 'synthesizer'),
  };
});

const selectedNode = computed<SwarmNodeItem | null>(() => {
  const all = swarm.value?.nodes || [];
  if (!all.length) return null;
  return (
    all.find((n) => n.task_id === selectedNodeId.value) ||
    all.find((n) => n.status === 'running') ||
    all.find((n) => n.role === 'worker') ||
    all[0]
  );
});

const selectedNodeProfilePerm = computed<SwarmProfilePermissionItem | null>(() => {
  const node = selectedNode.value;
  if (!node || !swarm.value) return null;
  return (
    swarm.value.profile_permissions.find((p) => p.name === node.assignee) || null
  );
});

const selectedNodeRoleLabel = computed<string>(() => {
  const node = selectedNode.value;
  if (!node) return '';
  if (node.role === 'root') return '01 · 任务黑板分派';
  if (node.role === 'worker') return '02 · 并行查证节点';
  if (node.role === 'verifier') return '03 · 交叉核验汇聚';
  return node.is_current_synthesizer ? '04 · 最终汇总 (当前生效)' : '04 · 最终汇总 (历史尝试)';
});

const selectedNodeRelations = computed(() => {
  const node = selectedNode.value;
  const allNodes = swarm.value?.nodes || [];
  const allLinks = swarm.value?.links || [];
  if (!node || !allNodes.length) {
    return { upstream: [] as SwarmNodeItem[], downstream: [] as SwarmNodeItem[] };
  }
  const byId = new Map<string, SwarmNodeItem>();
  for (const n of allNodes) byId.set(n.task_id, n);

  const upIds = new Set<string>();
  const downIds = new Set<string>();
  for (const l of allLinks) {
    if (l.to_task_id === node.task_id) upIds.add(l.from_task_id);
    if (l.from_task_id === node.task_id) downIds.add(l.to_task_id);
  }
  return {
    upstream: Array.from(upIds)
      .map((id) => byId.get(id))
      .filter((x): x is SwarmNodeItem => Boolean(x)),
    downstream: Array.from(downIds)
      .map((id) => byId.get(id))
      .filter((x): x is SwarmNodeItem => Boolean(x)),
  };
});

const filteredComments = computed(() => {
  const list = swarm.value?.comments || [];
  if (clueFilterMode.value === 'node' && selectedNode.value) {
    return list.filter((c) => c.task_id === selectedNode.value?.task_id);
  }
  return list;
});

function formatDurationRange(
  startIso: string | null | undefined,
  endIso: string | null | undefined
): string {
  if (!startIso) return '—';
  const s = new Date(startIso).getTime();
  if (Number.isNaN(s)) return '—';
  const e = endIso ? new Date(endIso).getTime() : Date.now();
  if (Number.isNaN(e)) return '—';
  const sec = Math.max(0, Math.round((e - s) / 1000));
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  const r = sec % 60;
  return `${m}m${r.toString().padStart(2, '0')}s`;
}

const isActivePolling = computed(
  () => swarm.value?.status === 'queued' || swarm.value?.status === 'running'
);

const isTerminal = computed(() =>
  ['completed', 'failed', 'cancelled'].includes(swarm.value?.status || '')
);

function stopPolling() {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
}

function syncPolling() {
  if (isActivePolling.value) {
    if (pollTimer === null) {
      pollTimer = window.setInterval(() => {
        fetchDetail(true);
      }, 3000);
    }
  } else {
    stopPolling();
  }
}

async function fetchDetail(silent = false) {
  if (!silent) {
    loading.value = true;
    loadError.value = '';
  }
  try {
    const res = await platformApi.getSwarm(props.swarmId);
    const prevStatus = swarm.value?.status;
    swarm.value = res.swarm;
    if (!selectedNodeId.value && res.swarm.nodes.length > 0) {
      const runningNode = res.swarm.nodes.find((n) => n.status === 'running');
      const firstWorker = res.swarm.nodes.find((n) => n.role === 'worker');
      selectedNodeId.value =
        runningNode?.task_id || firstWorker?.task_id || res.swarm.nodes[0].task_id;
    }
    if (!prevStatus && res.swarm.status === 'completed') {
      activeTab.value = 'result';
    }
    syncPolling();
  } catch (err) {
    if (!silent) {
      loadError.value =
        err instanceof Error ? err.message : '加载协作任务详情失败';
    }
  } finally {
    if (!silent) loading.value = false;
  }
}

async function loadSelectedNodeLog(taskId: string) {
  loadingNodeLog.value = true;
  loadedLogTaskId.value = taskId;
  nodeLogContent.value = '';
  nodeLogTruncated.value = false;
  try {
    const res = await platformApi.getSwarmNodeLog(props.swarmId, taskId);
    if (loadedLogTaskId.value === taskId) {
      nodeLogContent.value = res.content || '';
      nodeLogTruncated.value = res.truncated;
    }
  } catch (err) {
    emit(
      'toast',
      err instanceof Error ? err.message : '读取节点执行日志失败',
      'warn'
    );
  } finally {
    loadingNodeLog.value = false;
  }
}

function selectNode(node: SwarmNodeItem) {
  selectedNodeId.value = node.task_id;
  if (node.has_log && inspectorTab.value === 'log') {
    loadSelectedNodeLog(node.task_id);
  } else if (!node.has_log) {
    loadedLogTaskId.value = '';
    nodeLogContent.value = '';
  }
}

function switchInspectorTab(tab: 'summary' | 'log' | 'runs' | 'clues') {
  inspectorTab.value = tab;
  if (
    tab === 'log' &&
    selectedNode.value?.has_log &&
    loadedLogTaskId.value !== selectedNode.value.task_id
  ) {
    loadSelectedNodeLog(selectedNode.value.task_id);
  }
}

function startRename() {
  if (!swarm.value) return;
  titleDraft.value = swarm.value.title;
  editingTitle.value = true;
}

async function submitRename() {
  const next = titleDraft.value.trim();
  if (!next || !swarm.value || next === swarm.value.title) {
    editingTitle.value = false;
    return;
  }
  actionBusy.value = 'rename';
  try {
    const res = await platformApi.controlSwarm(props.swarmId, {
      action: 'rename',
      title: next,
    });
    swarm.value = res.swarm;
    editingTitle.value = false;
    emit('toast', '任务名称已更新', 'success');
  } catch (err) {
    emit(
      'toast',
      err instanceof Error ? err.message : '重命名失败',
      'warn'
    );
  } finally {
    actionBusy.value = null;
  }
}

async function runControl(action: 'cancel' | 'retry' | 'archive' | 'restore') {
  actionBusy.value = action;
  confirmCancel.value = false;
  try {
    const res = await platformApi.controlSwarm(props.swarmId, { action });
    swarm.value = res.swarm;
    syncPolling();
    const msgMap: Record<typeof action, string> = {
      cancel: '已终止执行并锁定后续派发',
      retry: '已重新激活任务并等待DBOS 调度器执行',
      archive: '协作任务已归档（历史节点记录保持不变）',
      restore: '协作任务已还原至当前任务视图',
    };
    emit('toast', msgMap[action], 'success');
  } catch (err) {
    emit(
      'toast',
      err instanceof Error ? err.message : '执行控制操作失败',
      'warn'
    );
  } finally {
    actionBusy.value = null;
  }
}

async function submitClue() {
  const text = clueText.value.trim();
  if (!text || !swarm.value) return;
  postingClue.value = true;
  try {
    const targetTaskId =
      clueTargetMode.value === 'selected' && selectedNode.value
        ? selectedNode.value.task_id
        : undefined;
    const res = await platformApi.postSwarmComment(props.swarmId, {
      content: text,
      task_id: targetTaskId,
    });
    swarm.value = res.swarm;
    clueText.value = '';
    emit('toast', '已写入看板补充信息', 'success');
  } catch (err) {
    emit(
      'toast',
      err instanceof Error ? err.message : '发送补充信息失败',
      'warn'
    );
  } finally {
    postingClue.value = false;
  }
}

watch(
  () => props.swarmId,
  () => {
    stopPolling();
    selectedNodeId.value = '';
    loadedLogTaskId.value = '';
    nodeLogContent.value = '';
    confirmCancel.value = false;
    fetchDetail(false);
  }
);

onMounted(() => {
  fetchDetail(false);
});

onUnmounted(() => {
  stopPolling();
});
</script>

<template>
  <div class="flex-1 min-w-0 min-h-0 flex flex-col bg-[#f5f7fb] dark:bg-[#111318]">
    <!-- Top Detail Bar -->
    <div
      class="shrink-0 px-5 py-3 bg-white dark:bg-[#181b22] border-b border-slate-200 dark:border-[#2a2f3c] flex flex-wrap items-center justify-between gap-3"
    >
      <div class="flex items-center gap-3 min-w-0">
        <button
          type="button"
          class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[12.5px] text-slate-600 dark:text-slate-300 inline-flex items-center gap-1.5 shrink-0"
          @click="emit('back')"
        >
          <ArrowLeft class="w-3.5 h-3.5" />
          <span>列表</span>
        </button>

        <div v-if="swarm" class="min-w-0 flex items-center gap-2.5">
          <div v-if="editingTitle" class="flex items-center gap-1.5">
            <input
              v-model="titleDraft"
              type="text"
              maxlength="100"
              class="h-8 w-64 px-2.5 rounded-md border border-[#1476ff] bg-white dark:bg-[#12151c] text-[13.5px] font-medium focus:outline-none"
              @keyup.enter="submitRename"
              @keyup.escape="editingTitle = false"
            />
            <button
              type="button"
              :disabled="actionBusy === 'rename'"
              class="h-8 px-2.5 rounded-md bg-[#1476ff] text-white text-[12px]"
              @click="submitRename"
            >
              <Check class="w-3.5 h-3.5" />
            </button>
          </div>
          <div v-else class="flex items-center gap-1.5 min-w-0">
            <h1
              class="text-[15px] font-semibold text-slate-900 dark:text-slate-100 truncate"
            >
              {{ swarm.title }}
            </h1>
            <button
              v-if="canManage && swarm.status !== 'archived'"
              type="button"
              class="w-6 h-6 rounded flex items-center justify-center text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-[#222733]"
              title="重命名任务"
              @click="startRename"
            >
              <Pencil class="w-3.5 h-3.5" />
            </button>
          </div>

          <span
            :class="[
              'px-2 py-0.5 rounded border text-[11.5px] font-medium shrink-0',
              statusTone(swarm.status),
            ]"
          >
            {{ statusLabel(swarm.status) }}
          </span>

          <span class="hidden md:inline text-[11.5px] font-mono text-slate-400 shrink-0">
            {{ swarm.id }}
          </span>
        </div>
      </div>

      <!-- Control Actions -->
      <div v-if="swarm" class="flex items-center gap-2 shrink-0">
        <button
          type="button"
          class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[12px] text-slate-600 dark:text-slate-300 inline-flex items-center gap-1"
          title="手动刷新状态"
          @click="fetchDetail(false)"
        >
          <RefreshCw class="w-3.5 h-3.5" />
          <span class="hidden sm:inline">刷新</span>
        </button>

        <template v-if="canManage">
          <!-- Cancel with inline confirmation -->
          <template v-if="swarm.status === 'queued' || swarm.status === 'running'">
            <div v-if="confirmCancel" class="flex items-center gap-1.5">
              <button
                type="button"
                :disabled="actionBusy !== null"
                class="h-8 px-2.5 rounded-md bg-rose-600 hover:bg-rose-700 text-white text-[12px] font-medium"
                @click="runControl('cancel')"
              >
                确认取消
              </button>
              <button
                type="button"
                class="h-8 px-2 rounded-md border border-slate-200 dark:border-[#323846] text-[12px] text-slate-500"
                @click="confirmCancel = false"
              >
                返回
              </button>
            </div>
            <button
              v-else
              type="button"
              :disabled="actionBusy !== null"
              class="h-8 px-3 rounded-md border border-rose-200 dark:border-rose-800/60 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30 text-[12px] font-medium inline-flex items-center gap-1.5"
              @click="confirmCancel = true"
            >
              <Square class="w-3 h-3" />
              <span>取消任务</span>
            </button>
          </template>

          <!-- Retry -->
          <button
            v-if="swarm.status === 'failed' || swarm.status === 'cancelled'"
            type="button"
            :disabled="actionBusy !== null"
            class="h-8 px-3 rounded-md bg-[#1476ff] hover:bg-[#0f64db] text-white text-[12px] font-medium inline-flex items-center gap-1.5"
            @click="runControl('retry')"
          >
            <Loader2 v-if="actionBusy === 'retry'" class="w-3.5 h-3.5 animate-spin" />
            <RotateCcw v-else class="w-3.5 h-3.5" />
            <span>{{ swarm.invalid_synthesizer_done ? '重新汇总' : '重试执行' }}</span>
          </button>

          <!-- Continue investigation -->
          <button
            v-if="isTerminal"
            type="button"
            class="h-8 px-3 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[12px] text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5"
            @click="emit('continue-swarm', swarm)"
          >
            <GitBranch class="w-3.5 h-3.5 text-[#1476ff]" />
            <span>继续调查</span>
          </button>

          <!-- Archive / Restore -->
          <button
            v-if="isTerminal"
            type="button"
            :disabled="actionBusy !== null"
            class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[12px] text-slate-600 dark:text-slate-300 inline-flex items-center gap-1"
            @click="runControl('archive')"
          >
            <Archive class="w-3.5 h-3.5" />
            <span>归档</span>
          </button>
          <button
            v-else-if="swarm.status === 'archived'"
            type="button"
            :disabled="actionBusy !== null"
            class="h-8 px-3 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[12px] text-slate-700 dark:text-slate-200 inline-flex items-center gap-1"
            @click="runControl('restore')"
          >
            <RotateCcw class="w-3.5 h-3.5" />
            <span>还原任务</span>
          </button>
        </template>
      </div>
    </div>

    <!-- 3-Tab Switcher -->
    <div
      v-if="swarm"
      class="shrink-0 px-5 bg-white dark:bg-[#181b22] border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between gap-4"
    >
      <div class="flex items-center gap-6">
        <button
          v-for="tab in [
            { id: 'overview', label: '概览' },
            { id: 'execution', label: '执行' },
            { id: 'result', label: '结果' },
          ]"
          :key="tab.id"
          type="button"
          :class="[
            'py-2.5 text-[13px] font-medium border-b-2 transition-colors',
            activeTab === tab.id
              ? 'border-[#1476ff] text-[#1476ff] dark:text-[#6ea8ff]'
              : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
          ]"
          @click="activeTab = tab.id as 'overview' | 'execution' | 'result'"
        >
          {{ tab.label }}
        </button>
      </div>
      <div class="text-[11.5px] text-slate-500 dark:text-slate-400 tabular-nums">
        验收 {{ swarm.criteria_progress.satisfied }}/{{ swarm.criteria_progress.total }}
        <span v-if="swarm.criteria_progress.insufficient > 0">
          · 证据不足 {{ swarm.criteria_progress.insufficient }}
        </span>
        · 最近活动 {{ formatTime(swarm.last_activity_at) }}
      </div>
    </div>

    <!-- Loading / Error Stage -->
    <div
      v-if="loading && !swarm"
      class="flex-1 flex items-center justify-center gap-2 text-[13px] text-slate-500"
    >
      <Loader2 class="w-4 h-4 animate-spin text-[#1476ff]" />
      <span>正在读取协作任务状态...</span>
    </div>

    <div
      v-else-if="loadError && !swarm"
      class="flex-1 flex flex-col items-center justify-center gap-3 p-6 text-center"
    >
      <AlertTriangle class="w-7 h-7 text-amber-500" />
      <p class="text-[13px] text-slate-700 dark:text-slate-300">{{ loadError }}</p>
      <button
        type="button"
        class="h-8 px-3 rounded-md bg-[#1476ff] text-white text-[12.5px]"
        @click="fetchDetail(false)"
      >
        重新加载
      </button>
    </div>

    <!-- Main Tab Content -->
    <div v-else-if="swarm" class="flex-1 min-h-0 overflow-y-auto p-5 space-y-4">
      <!-- Failure / Queue Reason Banner -->
      <div
        v-if="swarm.failure_reason"
        class="p-3.5 rounded-lg bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-800/60 text-[12.5px] text-rose-700 dark:text-rose-300 flex items-start gap-2.5"
      >
        <XCircle class="w-4 h-4 shrink-0 mt-0.5" />
        <div class="min-w-0">
          <div class="font-medium">执行异常说明</div>
          <p class="mt-0.5 leading-relaxed">{{ swarm.failure_reason }}</p>
        </div>
      </div>
      <div
        v-else-if="swarm.queue_reason && swarm.status === 'queued'"
        class="p-3 rounded-lg bg-amber-50/80 dark:bg-amber-950/25 border border-amber-200/80 dark:border-amber-800/50 text-[12.5px] text-amber-800 dark:text-amber-300 flex items-center gap-2"
      >
        <Clock class="w-4 h-4 shrink-0" />
        <span>{{ swarm.queue_reason }}</span>
      </div>

      <!-- TAB 1: OVERVIEW -->
      <div v-if="activeTab === 'overview'" class="max-w-5xl space-y-4">
        <div
          class="p-4 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] space-y-3"
        >
          <div class="text-[12px] font-medium text-slate-500">原始目标（创建时留档，只读）</div>
          <p class="text-[14px] text-slate-900 dark:text-slate-100 leading-relaxed">
            {{ swarm.original_goal }}
          </p>
          <div class="pt-2 border-t border-slate-100 dark:border-[#242936] flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[12px] text-slate-500">
            <span>类型：事件研判</span>
            <span>发起人：{{ swarm.creator_id }}</span>
            <span>超时阈值：<span class="tabular-nums">{{ swarm.timeout_sec }}s</span></span>
            <span>创建时间：{{ formatTime(swarm.created_at) }}</span>
            <a
              v-if="isSafeExternalUrl(swarm.source_url)"
              :href="swarm.source_url || '#'"
              target="_blank"
              rel="noopener noreferrer"
              class="inline-flex items-center gap-1 text-[#1476ff] hover:underline"
            >
              <span>返回来源告警 {{ swarm.source_id || '' }}</span>
              <ExternalLink class="w-3 h-3" />
            </a>
            <span v-else-if="swarm.source_id" class="font-mono">
              关联来源：{{ swarm.source_type }} / {{ swarm.source_id }}
            </span>
          </div>
        </div>

        <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <!-- Scope -->
          <div
            class="p-4 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] space-y-2.5"
          >
            <div class="text-[12.5px] font-semibold text-slate-800 dark:text-slate-100">
              范围与操作要求（Agent 指令）
            </div>
            <dl class="space-y-1.5 text-[12.5px]">
              <div class="flex gap-2">
                <dt class="w-20 text-slate-400 shrink-0">租户/环境</dt>
                <dd class="text-slate-700 dark:text-slate-200 font-mono">
                  {{ swarm.scope?.tenant || 'default' }}
                </dd>
              </div>
              <div class="flex gap-2">
                <dt class="w-20 text-slate-400 shrink-0">核查对象</dt>
                <dd class="text-slate-700 dark:text-slate-200 font-mono break-all">
                  {{
                    (swarm.scope?.targets?.length
                      ? swarm.scope.targets
                      : swarm.related_objects
                    ).join(' · ') || '未指定'
                  }}
                </dd>
              </div>
              <div class="flex gap-2">
                <dt class="w-20 text-slate-400 shrink-0">时间窗</dt>
                <dd class="text-slate-700 dark:text-slate-200">
                  {{ swarm.scope?.time_window || '近 24 小时' }}
                </dd>
              </div>
              <div class="flex gap-2">
                <dt class="w-20 text-slate-400 shrink-0">补充约束</dt>
                <dd class="text-slate-700 dark:text-slate-200 leading-relaxed">
                  {{ swarm.scope?.constraints_note || '未附加额外任务限制（直接沿用所选 Profile 已配置权限）' }}
                </dd>
              </div>
            </dl>
          </div>

          <!-- Inherited Profile Permissions -->
          <div
            class="p-4 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] space-y-2.5"
          >
            <div class="flex items-center justify-between">
              <span class="text-[12.5px] font-semibold text-slate-800 dark:text-slate-100">
                参与 Profile 已确认权限（沿用既有配置）
              </span>
              <ShieldCheck class="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
            </div>
            <div class="divide-y divide-slate-100 dark:divide-[#242936]">
              <div
                v-for="pp in swarm.profile_permissions"
                :key="pp.name"
                class="py-2 first:pt-0 last:pb-0 text-[12px]"
              >
                <div class="flex items-center justify-between">
                  <span class="font-medium text-slate-800 dark:text-slate-200">
                    {{ pp.display_name }}
                    <span class="font-mono text-slate-400 font-normal ml-1">{{ pp.name }}</span>
                  </span>
                  <span class="text-emerald-600 dark:text-emerald-400 text-[11px]">
                    沿用 Profile 配置
                  </span>
                </div>
                <div class="text-[11.5px] text-slate-500 mt-0.5">
                  工具集：{{ pp.enabled_toolsets.join(' · ') || '沿用 Profile 默认配置' }}
                  <span v-if="pp.bound_kb_ids.length">
                    · 知识库：{{ pp.bound_kb_ids.join(', ') }}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- Criteria Spec Table -->
        <div
          class="p-4 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] space-y-2.5"
        >
          <div class="text-[12.5px] font-semibold text-slate-800 dark:text-slate-100">
            验收标准清单
          </div>
          <div class="divide-y divide-slate-100 dark:divide-[#242936]">
            <div
              v-for="c in swarm.criteria"
              :key="c.id"
              class="py-2 flex items-center justify-between gap-4 text-[12.5px]"
            >
              <div class="flex items-center gap-2.5 min-w-0">
                <span class="font-mono text-[11.5px] text-slate-400">{{ c.id }}</span>
                <span class="text-slate-800 dark:text-slate-200">{{ c.title }}</span>
              </div>
              <span :class="['text-[12px] font-medium shrink-0', criterionStatusText(c.status).cls]">
                {{ criterionStatusText(c.status).label }}
              </span>
            </div>
          </div>
        </div>

        <!-- Parent Swarms -->
        <div
          v-if="swarm.parent_swarms.length > 0"
          class="p-4 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] space-y-2"
        >
          <div class="text-[12.5px] font-semibold text-slate-800 dark:text-slate-100">
            关联前序协作任务
          </div>
          <div class="flex flex-wrap gap-2">
            <button
              v-for="ps in swarm.parent_swarms"
              :key="ps.id"
              type="button"
              class="px-3 py-1.5 rounded-md border border-slate-200 dark:border-[#323846] hover:border-[#1476ff] text-[12px] text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5"
              @click="emit('open-swarm', ps.id)"
            >
              <GitBranch class="w-3.5 h-3.5 text-[#1476ff]" />
              <span>{{ ps.title }}</span>
              <span class="font-mono text-[11px] text-slate-400">{{ ps.id }}</span>
            </button>
          </div>
        </div>
      </div>

      <!-- TAB 2: EXECUTION (Interactive Multi-Agent DAG Topology + Right Synchronized Node Detail Inspector) -->
      <div
        v-else-if="activeTab === 'execution'"
        class="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start"
      >
        <!-- Left (7 cols): Interactive Multi-Agent DAG Topology Canvas -->
        <SwarmTopologyCanvas
          class="lg:col-span-7"
          :nodes="swarm.nodes"
          :links="swarm.links"
          :profile-permissions="swarm.profile_permissions"
          :comments="swarm.comments"
          :selected-node-id="selectedNode?.task_id || ''"
          :invalid-synthesizer-done="swarm.invalid_synthesizer_done"
          @select-node="selectNode"
        />

        <!-- Right (5 cols): Synchronized Node Detail Inspector Panel -->
        <div
          v-if="selectedNode"
          class="lg:col-span-5 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] flex flex-col overflow-hidden"
        >
          <!-- Inspector Header -->
          <div class="p-4 border-b border-slate-200 dark:border-[#2a2f3c] space-y-2">
            <div class="flex items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
              <span class="font-medium text-[#1476ff] dark:text-[#6ea8ff]">
                {{ selectedNodeRoleLabel }}
              </span>
              <span class="font-mono tabular-nums">
                {{ selectedNode.task_id }} · 耗时
                {{ formatDurationRange(selectedNode.started_at, selectedNode.completed_at) }}
              </span>
            </div>

            <div class="flex items-start justify-between gap-3">
              <h3 class="text-[14px] font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                {{ selectedNode.title }}
              </h3>
              <span
                :class="[
                  'text-[11.5px] font-medium shrink-0',
                  selectedNode.status === 'done'
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : selectedNode.status === 'running'
                      ? 'text-[#1476ff] dark:text-[#6ea8ff]'
                      : selectedNode.status === 'blocked'
                        ? 'text-rose-600 dark:text-rose-400'
                        : 'text-slate-500',
                ]"
              >
                {{ nodeStatusLabel(selectedNode.status) }}
              </span>
            </div>

            <div class="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11.5px] text-slate-500 dark:text-slate-400">
              <span>
                负责智能体：
                <strong class="font-medium text-slate-800 dark:text-slate-200">
                  {{ selectedNodeProfilePerm?.display_name || selectedNode.assignee }}
                </strong>
                <span class="font-mono text-slate-400 ml-1">@{{ selectedNode.assignee }}</span>
              </span>
              <span>·</span>
              <span class="tabular-nums">尝试 #{{ Math.max(selectedNode.runs.length, selectedNode.status === 'done' ? 1 : 0) }}</span>
              <template v-if="selectedNode.started_at">
                <span>·</span>
                <span class="tabular-nums">启动于 {{ formatTime(selectedNode.started_at) }}</span>
              </template>
            </div>
          </div>

          <!-- 4 Sub-Tabs Bar -->
          <div
            class="px-4 bg-slate-50/70 dark:bg-[#14171f] border-b border-slate-200 dark:border-[#2a2f3c] flex items-center gap-5"
          >
            <button
              v-for="sub in [
                { id: 'summary', label: '输出摘要' },
                { id: 'log', label: selectedNode.has_log ? '执行日志 (已落盘)' : '执行日志' },
                { id: 'runs', label: `尝试记录 (${selectedNode.runs.length})` },
                { id: 'clues', label: `线索留言 (${swarm.comments.length})` },
              ]"
              :key="sub.id"
              type="button"
              :class="[
                'py-2 text-[12px] font-medium border-b-2 transition-colors whitespace-nowrap',
                inspectorTab === sub.id
                  ? 'border-[#1476ff] text-[#1476ff] dark:text-[#6ea8ff]'
                  : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
              ]"
              @click="switchInspectorTab(sub.id as 'summary' | 'log' | 'runs' | 'clues')"
            >
              {{ sub.label }}
            </button>
          </div>

          <!-- Sub-Tab 1: Output Summary & Inherited Context -->
          <div v-if="inspectorTab === 'summary'" class="p-4 space-y-3.5">
            <!-- Upstream / Downstream Topology Context -->
            <div
              class="p-3 rounded-md bg-slate-50 dark:bg-[#14171f] border border-slate-200/80 dark:border-[#262b38] space-y-2 text-[11.5px]"
            >
              <div class="flex items-start justify-between gap-2">
                <span class="text-slate-400 shrink-0 w-16">上游输入</span>
                <div class="flex-1 text-right">
                  <span v-if="selectedNodeRelations.upstream.length === 0" class="text-slate-400">
                    起始根节点（无前置依赖）
                  </span>
                  <div v-else class="flex flex-wrap justify-end gap-1.5">
                    <button
                      v-for="up in selectedNodeRelations.upstream"
                      :key="up.task_id"
                      type="button"
                      class="text-[#1476ff] dark:text-[#6ea8ff] hover:underline font-medium"
                      @click="selectNode(up)"
                    >
                      {{ up.title }} ({{ nodeStatusLabel(up.status) }})
                    </button>
                  </div>
                </div>
              </div>
              <div class="flex items-start justify-between gap-2">
                <span class="text-slate-400 shrink-0 w-16">下游汇聚</span>
                <div class="flex-1 text-right">
                  <span v-if="selectedNodeRelations.downstream.length === 0" class="text-slate-400">
                    终态汇总节点（交付最终结论）
                  </span>
                  <div v-else class="flex flex-wrap justify-end gap-1.5">
                    <button
                      v-for="down in selectedNodeRelations.downstream"
                      :key="down.task_id"
                      type="button"
                      class="text-[#1476ff] dark:text-[#6ea8ff] hover:underline font-medium"
                      @click="selectNode(down)"
                    >
                      {{ down.title }} ({{ nodeStatusLabel(down.status) }})
                    </button>
                  </div>
                </div>
              </div>
              <div
                v-if="selectedNodeProfilePerm"
                class="pt-2 border-t border-slate-200/60 dark:border-[#242936] text-slate-500 dark:text-slate-400 leading-relaxed"
              >
                <div>
                  工具集：
                  <span class="font-mono text-slate-700 dark:text-slate-200">
                    {{ selectedNodeProfilePerm.enabled_toolsets.join(' · ') || '默认基础工具' }}
                  </span>
                </div>
                <div v-if="selectedNodeProfilePerm.bound_kb_ids.length > 0" class="mt-0.5">
                  挂载知识库：
                  <span class="font-mono text-slate-700 dark:text-slate-200">
                    {{ selectedNodeProfilePerm.bound_kb_ids.join(' · ') }}
                  </span>
                </div>
              </div>
            </div>

            <!-- Failure / Validation Alert -->
            <div
              v-if="selectedNode.last_failure_error"
              class="p-2.5 rounded-md bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-800/60 text-[12px] text-rose-700 dark:text-rose-300"
            >
              最近异常：{{ selectedNode.last_failure_error }}
            </div>
            <div
              v-else-if="selectedNode.role === 'synthesizer' && !selectedNode.is_current_synthesizer"
              class="p-2.5 rounded-md bg-amber-50 dark:bg-amber-950/30 border border-amber-200/80 dark:border-amber-800/60 text-[12px] text-amber-800 dark:text-amber-300"
            >
              该节点为历史汇总尝试（输出格式未通过结构化校验），系统已通过「重新汇总」派生新的生效汇总节点。
            </div>

            <!-- Node Output Summary -->
            <div>
              <div class="flex items-center justify-between mb-1.5">
                <span class="text-[11.5px] font-medium text-slate-500">节点阶段输出 / 查证结论</span>
                <button
                  v-if="selectedNode.has_log"
                  type="button"
                  class="text-[11.5px] text-[#1476ff] hover:underline inline-flex items-center gap-1"
                  @click="switchInspectorTab('log')"
                >
                  <Terminal class="w-3 h-3" />
                  <span>查看完整终端日志</span>
                </button>
              </div>
              <pre
                v-if="selectedNode.result"
                class="p-3 rounded-md bg-slate-50 dark:bg-[#12151c] border border-slate-200/80 dark:border-[#272c3a] text-[12px] text-slate-800 dark:text-slate-200 whitespace-pre-wrap break-words max-h-72 overflow-y-auto font-mono leading-relaxed"
              >{{ selectedNode.result }}</pre>
              <div
                v-else
                class="py-8 px-4 rounded-md bg-slate-50/70 dark:bg-[#12151c] border border-dashed border-slate-200 dark:border-[#272c3a] text-center text-[12px] text-slate-400"
              >
                {{
                  selectedNode.status === 'running'
                    ? '智能体正在执行核查与工具调用，完成后将在此展示阶段结论...'
                    : '该节点尚无已完成输出（等待前置依赖节点完成或派发）。'
                }}
              </div>
            </div>
          </div>

          <!-- Sub-Tab 2: Persistent Worker Log -->
          <div v-else-if="inspectorTab === 'log'" class="p-4 space-y-2.5">
            <div class="flex items-center justify-between">
              <div class="text-[11.5px] text-slate-500">
                持久化 Worker 执行日志
                <span v-if="nodeLogTruncated" class="text-amber-600 ml-1">
                  (已截取尾部 64KB)
                </span>
              </div>
              <button
                v-if="selectedNode.has_log"
                type="button"
                class="h-6 px-2 rounded border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[11px] text-slate-600 dark:text-slate-300 inline-flex items-center gap-1"
                @click="loadSelectedNodeLog(selectedNode.task_id)"
              >
                <RefreshCw class="w-3 h-3" />
                <span>刷新日志</span>
              </button>
            </div>

            <div
              v-if="!selectedNode.has_log"
              class="py-10 text-center text-[12px] text-slate-400 bg-slate-50/60 dark:bg-[#12151c] rounded-md border border-dashed border-slate-200 dark:border-[#272c3a]"
            >
              当前节点尚未生成持久化日志文件。
            </div>
            <div
              v-else-if="loadingNodeLog"
              class="py-10 text-[12px] text-slate-400 flex items-center justify-center gap-2"
            >
              <Loader2 class="w-4 h-4 animate-spin text-[#1476ff]" />
              <span>正在读取节点日志文件...</span>
            </div>
            <pre
              v-else
              class="p-3 rounded-md bg-[#0f131a] text-slate-200 text-[11.5px] whitespace-pre-wrap break-all max-h-80 overflow-y-auto font-mono leading-relaxed"
            >{{ nodeLogContent || '（日志文件为空）' }}</pre>
          </div>

          <!-- Sub-Tab 3: Run Attempts History -->
          <div v-else-if="inspectorTab === 'runs'" class="p-4 space-y-2">
            <div
              v-if="selectedNode.runs.length === 0"
              class="py-10 text-center text-[12px] text-slate-400 bg-slate-50/60 dark:bg-[#12151c] rounded-md border border-dashed border-slate-200 dark:border-[#272c3a]"
            >
              尚未产生 Worker 历史执行尝试记录。
            </div>
            <div v-else class="space-y-2 max-h-80 overflow-y-auto pr-1">
              <div
                v-for="(run, idx) in selectedNode.runs"
                :key="run.id"
                class="p-3 rounded-md bg-slate-50/80 dark:bg-[#14171f] border border-slate-200/70 dark:border-[#262b38] text-[12px] space-y-1.5"
              >
                <div class="flex items-center justify-between gap-2">
                  <span class="font-semibold text-slate-800 dark:text-slate-100 tabular-nums">
                    尝试 #{{ idx + 1 }} · @{{ run.profile }}
                  </span>
                  <span class="text-[11px] font-mono tabular-nums text-slate-500">
                    {{ run.status }} · 耗时 {{ formatDurationRange(run.started_at, run.ended_at) }}
                  </span>
                </div>
                <div class="text-[11px] text-slate-400 tabular-nums">
                  开始：{{ formatTime(run.started_at) }}
                  <span v-if="run.ended_at"> · 结束：{{ formatTime(run.ended_at) }}</span>
                </div>
                <p
                  v-if="run.summary"
                  class="text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed whitespace-pre-wrap"
                >
                  {{ run.summary }}
                </p>
                <div v-if="run.error" class="text-[11.5px] text-rose-600 dark:text-rose-400">
                  异常：{{ run.error }}
                </div>
              </div>
            </div>
          </div>

          <!-- Sub-Tab 4: Clue Comments & Composer -->
          <div v-else class="p-4 flex flex-col justify-between gap-3">
            <div class="space-y-2.5">
              <div class="flex items-center justify-between gap-2">
                <span class="text-[12px] font-medium text-slate-600 dark:text-slate-300">
                  协作线索记录
                </span>
                <div class="flex items-center gap-1 p-0.5 rounded bg-slate-100 dark:bg-[#222734] text-[11px]">
                  <button
                    type="button"
                    :class="[
                      'px-2 py-0.5 rounded transition-colors',
                      clueFilterMode === 'all'
                        ? 'bg-white dark:bg-[#181b22] text-slate-900 dark:text-slate-100 shadow-2xs'
                        : 'text-slate-500',
                    ]"
                    @click="clueFilterMode = 'all'"
                  >
                    全部 ({{ swarm.comments.length }})
                  </button>
                  <button
                    type="button"
                    :class="[
                      'px-2 py-0.5 rounded transition-colors',
                      clueFilterMode === 'node'
                        ? 'bg-white dark:bg-[#181b22] text-slate-900 dark:text-slate-100 shadow-2xs'
                        : 'text-slate-500',
                    ]"
                    @click="clueFilterMode = 'node'"
                  >
                    当前节点
                  </button>
                </div>
              </div>

              <div
                v-if="filteredComments.length === 0"
                class="py-8 text-center text-[12px] text-slate-400 bg-slate-50/60 dark:bg-[#12151c] rounded-md border border-dashed border-slate-200 dark:border-[#272c3a]"
              >
                暂无关联补充线索。可在下方追加最新核查信息。
              </div>
              <div v-else class="space-y-2 max-h-64 overflow-y-auto pr-1">
                <div
                  v-for="cm in filteredComments"
                  :key="cm.id"
                  class="p-2.5 rounded-md bg-slate-50 dark:bg-[#14171f] border border-slate-200/70 dark:border-[#262b38] text-[12px]"
                >
                  <div class="flex items-center justify-between text-[11px] text-slate-400 mb-1">
                    <span class="font-medium text-slate-600 dark:text-slate-300">
                      {{ cm.author }}
                      <span class="font-mono text-slate-400 ml-1">· {{ cm.task_id }}</span>
                    </span>
                    <span class="tabular-nums">{{ formatTime(cm.created_at) }}</span>
                  </div>
                  <p class="text-slate-700 dark:text-slate-200 whitespace-pre-wrap leading-relaxed">
                    {{ cm.body }}
                  </p>
                </div>
              </div>
            </div>

            <div
              v-if="canManage && swarm.status !== 'archived'"
              class="pt-3 border-t border-slate-100 dark:border-[#242936] space-y-2"
            >
              <div class="flex items-center justify-between gap-2 text-[11px] text-slate-500">
                <span>对后续待执行节点或重试生效</span>
                <select
                  v-model="clueTargetMode"
                  class="h-6 px-1.5 rounded border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[11px] shrink-0"
                >
                  <option value="selected">写入当前节点 ({{ selectedNode.task_id }})</option>
                  <option value="root">写入任务总黑板</option>
                </select>
              </div>
              <div class="flex gap-2">
                <textarea
                  v-model="clueText"
                  rows="2"
                  placeholder="补充新的 IOC、账号说明或排查重点..."
                  class="flex-1 px-2.5 py-1.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] focus:outline-none focus:border-[#1476ff]"
                />
                <button
                  type="button"
                  :disabled="!clueText.trim() || postingClue"
                  class="px-3 rounded-md bg-[#1476ff] hover:bg-[#0f64db] disabled:opacity-40 text-white text-[12px] font-medium inline-flex items-center justify-center gap-1 shrink-0"
                  @click="submitClue"
                >
                  <Loader2 v-if="postingClue" class="w-3.5 h-3.5 animate-spin" />
                  <Send v-else class="w-3.5 h-3.5" />
                  <span>发送</span>
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- TAB 3: RESULT -->
      <div v-else class="max-w-5xl space-y-4">
        <div
          v-if="!swarm.final_result"
          class="p-8 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] text-center space-y-2.5"
        >
          <FileText class="w-7 h-7 text-slate-400 mx-auto" />
          <div class="text-[14px] font-medium text-slate-800 dark:text-slate-200">
            {{
              swarm.invalid_synthesizer_done
                ? '汇总节点返回格式未通过结构化校验'
                : '尚未生成最终结构化结论'
            }}
          </div>
          <p class="text-[12.5px] text-slate-500 max-w-md mx-auto">
            {{
              swarm.invalid_synthesizer_done
                ? swarm.synthesizer_validation_error
                : '当并行查证、交叉核验与汇总节点完成后，将在此展示结论、逐条验收评估与原始证据引用。'
            }}
          </p>
          <button
            v-if="swarm.invalid_synthesizer_done && canManage"
            type="button"
            class="mt-1 h-8 px-4 rounded-md bg-[#1476ff] text-white text-[12.5px] font-medium"
            @click="runControl('retry')"
          >
            创建新的汇总尝试
          </button>
        </div>

        <template v-else>
          <!-- Verdict Summary -->
          <div
            class="p-4 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] space-y-2.5"
          >
            <div class="flex items-center justify-between gap-3">
              <div class="flex items-center gap-2">
                <CheckCircle2 class="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                <span class="text-[14px] font-semibold text-slate-900 dark:text-slate-100">
                  研判结论：{{ swarm.final_result.verdict }}
                </span>
              </div>
              <div class="flex items-center gap-2">
                <a
                  v-if="isSafeExternalUrl(swarm.source_url)"
                  :href="swarm.source_url || '#'"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="h-7 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] hover:border-[#1476ff] text-[12px] text-[#1476ff] inline-flex items-center gap-1"
                >
                  <span>回到来源告警</span>
                  <ExternalLink class="w-3 h-3" />
                </a>
                <button
                  v-if="canManage && isTerminal"
                  type="button"
                  class="h-7 px-2.5 rounded-md bg-[#1476ff] text-white text-[12px] font-medium inline-flex items-center gap-1"
                  @click="emit('continue-swarm', swarm)"
                >
                  <GitBranch class="w-3 h-3" />
                  <span>基于此任务继续调查</span>
                </button>
              </div>
            </div>
            <p class="text-[13px] text-slate-700 dark:text-slate-200 leading-relaxed whitespace-pre-wrap">
              {{ swarm.final_result.summary }}
            </p>
          </div>

          <!-- Per-Criterion Verification Table -->
          <div
            class="rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] overflow-hidden"
          >
            <div
              class="px-4 py-2.5 border-b border-slate-200 dark:border-[#2a2f3c] text-[12.5px] font-semibold text-slate-800 dark:text-slate-100"
            >
              逐条验收标准核验结果
            </div>
            <div class="overflow-x-auto">
              <table class="w-full text-left border-collapse text-[12.5px]">
                <thead>
                  <tr
                    class="border-b border-slate-200 dark:border-[#2a2f3c] text-[11.5px] text-slate-500 bg-slate-50/70 dark:bg-[#14171f]"
                  >
                    <th class="py-2 px-4 font-medium w-16">编号</th>
                    <th class="py-2 px-4 font-medium">验收项</th>
                    <th class="py-2 px-4 font-medium w-24">判定</th>
                    <th class="py-2 px-4 font-medium">证据引用</th>
                    <th class="py-2 px-4 font-medium">缺口说明</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-100 dark:divide-[#242936]">
                  <tr
                    v-for="item in swarm.final_result.criteria_results"
                    :key="item.id"
                  >
                    <td class="py-2.5 px-4 font-mono text-slate-400 align-top">
                      {{ item.id }}
                    </td>
                    <td class="py-2.5 px-4 text-slate-800 dark:text-slate-200 align-top">
                      {{ item.title }}
                    </td>
                    <td class="py-2.5 px-4 align-top">
                      <span
                        :class="[
                          'font-medium',
                          criterionStatusText(item.status).cls,
                        ]"
                      >
                        {{ criterionStatusText(item.status).label }}
                      </span>
                    </td>
                    <td class="py-2.5 px-4 font-mono text-[11.5px] text-slate-600 dark:text-slate-300 align-top">
                      <div v-if="item.evidence_refs.length === 0" class="text-slate-400">—</div>
                      <ul v-else class="space-y-0.5">
                        <li v-for="(refItem, rIdx) in item.evidence_refs" :key="rIdx">
                          {{ refItem }}
                        </li>
                      </ul>
                    </td>
                    <td class="py-2.5 px-4 text-slate-600 dark:text-slate-300 align-top">
                      {{ item.gap_note || '—' }}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>

          <!-- Unresolved & Evidence Refs -->
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div
              class="p-4 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] space-y-2"
            >
              <div class="text-[12.5px] font-semibold text-slate-800 dark:text-slate-100">
                未确认事项 ({{ swarm.final_result.unresolved_items.length }})
              </div>
              <div
                v-if="swarm.final_result.unresolved_items.length === 0"
                class="text-[12px] text-slate-400"
              >
                无待补充项。
              </div>
              <ul v-else class="list-disc pl-4 space-y-1 text-[12.5px] text-slate-700 dark:text-slate-300">
                <li
                  v-for="(u, idx) in swarm.final_result.unresolved_items"
                  :key="idx"
                >
                  {{ u }}
                </li>
              </ul>
            </div>

            <div
              class="p-4 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] space-y-2"
            >
              <div class="text-[12.5px] font-semibold text-slate-800 dark:text-slate-100">
                原始证据引用 ({{ swarm.final_result.evidence_refs.length }})
              </div>
              <div
                v-if="swarm.final_result.evidence_refs.length === 0"
                class="text-[12px] text-slate-400"
              >
                无附加证据 URI。
              </div>
              <ul v-else class="space-y-1 text-[12px] font-mono text-slate-600 dark:text-slate-300 break-all">
                <li
                  v-for="(ev, idx) in swarm.final_result.evidence_refs"
                  :key="idx"
                >
                  {{ ev }}
                </li>
              </ul>
            </div>
          </div>
        </template>
      </div>
    </div>
  </div>
</template>
