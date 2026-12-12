<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Code2,
  FileText,
  Loader2,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  StopCircle,
  Terminal,
} from 'lucide-vue-next';
import { platformApi } from '../../api/endpoints';
import type {
  ProfileItem,
  SingleTaskRunItem,
  SingleTaskTemplateItem,
} from '../../types';
import SingleTaskCreateDrawer from './SingleTaskCreateDrawer.vue';
import SingleTaskTemplateModal from './SingleTaskTemplateModal.vue';
import TaskApiGuideModal from './TaskApiGuideModal.vue';

const props = defineProps<{
  focusTaskId?: string | null;
}>();

const emit = defineEmits<{
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
  (e: 'consumed-focus'): void;
}>();

const tasks = ref<SingleTaskRunItem[]>([]);
const profiles = ref<ProfileItem[]>([]);
const templates = ref<SingleTaskTemplateItem[]>([]);
const loading = ref(true);
const loadError = ref('');

const searchQuery = ref('');
const statusFilter = ref('');
const triggerFilter = ref('');
const selectedTaskId = ref<string | null>(null);

const createOpen = ref(false);
const createInitialTplId = ref<string | null>(null);
const templateModalOpen = ref(false);
const templateModalInitialId = ref<string | null>(null);
const apiModalOpen = ref(false);
const cancelling = ref(false);

let pollTimer: number | null = null;
let searchDebounce: number | null = null;

const selectedTask = computed<SingleTaskRunItem | null>(() => {
  if (!selectedTaskId.value) return tasks.value[0] || null;
  return (
    tasks.value.find((t) => t.task_id === selectedTaskId.value) ||
    tasks.value[0] ||
    null
  );
});

function statusLabel(status: string): string {
  switch (status) {
    case 'queued':
      return '排队中';
    case 'running':
      return '执行中';
    case 'succeeded':
      return '已完成';
    case 'failed':
      return '执行失败';
    case 'cancelled':
      return '已取消';
    case 'timeout':
      return '执行超时';
    default:
      return status;
  }
}

function statusDotClass(status: string): string {
  switch (status) {
    case 'succeeded':
      return 'bg-emerald-500';
    case 'running':
      return 'bg-[#1476ff]';
    case 'queued':
      return 'bg-amber-500';
    case 'failed':
    case 'timeout':
      return 'bg-rose-500';
    default:
      return 'bg-slate-400';
  }
}

function triggerLabel(src: string | undefined): string {
  switch (src) {
    case 'api':
      return '同步 API';
    case 'schedule':
      return '定时触发';
    default:
      return '控制台手动';
  }
}

function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

async function loadMeta() {
  try {
    const [profRes, tplRes] = await Promise.all([
      platformApi.listProfiles().catch(async () => {
        const ag = await platformApi.listEnabledAgents();
        return {
          items: ag.items.map((a) => ({
            name: a.name,
            display_name: a.display_name,
            description: a.description,
            enabled: true,
            tier: a.tier,
            task_concurrency_limit: 3,
            model: a.model,
            provider_id: '',
            reasoning_effort: 'Medium' as const,
            agents_md: '',
            soul_md: '',
            enabled_toolsets: [],
            shared_skills: [],
            synced_shared_skills: [],
            last_skill_sync_at: null,
            profile_skills: [],
            bound_kb_ids: a.bound_kb_ids,
            mcp_servers: [],
            runtime: {
              status: a.runtime_status,
              pid: null,
              active_sessions: 0,
              active_tasks: 0,
              memory_rss_mb: 0,
              last_active_at: '',
              pending_config_change: false,
            },
          })),
        };
      }),
      platformApi.listSingleTaskTemplates().catch(() => ({ items: [] })),
    ]);
    profiles.value = profRes.items;
    templates.value = tplRes.items;
  } catch {
    // non-fatal
  }
}

async function fetchTasks(silent = false) {
  if (!silent) {
    loading.value = true;
    loadError.value = '';
  }
  try {
    const res = await platformApi.listSingleTasks({
      status: statusFilter.value || undefined,
      trigger_source: triggerFilter.value || undefined,
      q: searchQuery.value.trim() || undefined,
      limit: 80,
    });
    tasks.value = res.items;
    if (!selectedTaskId.value && res.items.length > 0) {
      selectedTaskId.value = res.items[0].task_id;
    }
  } catch (err) {
    if (!silent) {
      loadError.value = err instanceof Error ? err.message : '加载单次任务列表失败';
    }
  } finally {
    if (!silent) loading.value = false;
  }
}

async function ensureFocusedTask(taskId: string) {
  selectedTaskId.value = taskId;
  if (!tasks.value.some((t) => t.task_id === taskId)) {
    try {
      const res = await platformApi.getSingleTask(taskId);
      tasks.value = [res.task, ...tasks.value];
    } catch {
      // ignore if missing
    }
  }
}

watch(
  () => props.focusTaskId,
  (val) => {
    if (!val) return;
    ensureFocusedTask(val);
    emit('consumed-focus');
  },
  { immediate: true }
);

watch(searchQuery, () => {
  if (searchDebounce !== null) window.clearTimeout(searchDebounce);
  searchDebounce = window.setTimeout(() => fetchTasks(false), 260);
});

watch([statusFilter, triggerFilter], () => {
  fetchTasks(false);
});

function openCreate(templateId?: string | null) {
  createInitialTplId.value = templateId || 'tpl-single-incident-triage';
  createOpen.value = true;
}

function handleTaskCreated(created: SingleTaskRunItem) {
  createOpen.value = false;
  selectedTaskId.value = created.task_id;
  tasks.value = [created, ...tasks.value.filter((t) => t.task_id !== created.task_id)];
}

async function handleCancelSelected() {
  if (!selectedTask.value) return;
  cancelling.value = true;
  try {
    const res = await platformApi.cancelSingleTask(selectedTask.value.task_id);
    tasks.value = tasks.value.map((t) =>
      t.task_id === res.task.task_id ? res.task : t
    );
    emit('toast', '已发送任务取消请求', 'info');
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '取消任务失败', 'warn');
  } finally {
    cancelling.value = false;
  }
}

async function handleRerunSelected() {
  if (!selectedTask.value) return;
  const cur = selectedTask.value;
  try {
    const res = await platformApi.submitSingleTask({
      agent: cur.agent,
      title: cur.title ? `${cur.title}（重跑）` : undefined,
      goal: cur.goal || cur.input,
      boundaries: cur.boundaries || '',
      acceptance_criteria: cur.acceptance_criteria || [],
      output_schema:
        cur.output_schema && Object.keys(cur.output_schema).length > 0
          ? cur.output_schema
          : undefined,
      timeout_sec: cur.timeout_sec || 600,
    });
    selectedTaskId.value = res.task.task_id;
    tasks.value = [res.task, ...tasks.value];
    emit('toast', '已重新提交执行该单次任务', 'success');
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '重新提交失败', 'warn');
  }
}

onMounted(() => {
  loadMeta();
  fetchTasks(false);
  pollTimer = window.setInterval(() => {
    if (tasks.value.some((t) => t.status === 'queued' || t.status === 'running')) {
      fetchTasks(true);
    }
  }, 2500);
});

onUnmounted(() => {
  if (pollTimer !== null) window.clearInterval(pollTimer);
  if (searchDebounce !== null) window.clearTimeout(searchDebounce);
});
</script>

<template>
  <div class="flex-1 min-w-0 min-h-0 flex flex-col bg-[#f5f7fb] dark:bg-[#111318]">
    <!-- Top Header -->
    <div
      class="shrink-0 px-6 py-4 bg-white dark:bg-[#181b22] border-b border-slate-200 dark:border-[#2a2f3c] flex flex-wrap items-center justify-between gap-3"
    >
      <div>
        <h1 class="text-[16px] font-semibold text-slate-900 dark:text-slate-100">
          单次任务中心
        </h1>
        <p class="text-[12px] text-slate-500 dark:text-slate-400 mt-0.5">
          单智能体 Agno 单次任务执行 · 支持目标 / 边界 / 验收条件、预设变量模板与同步 API（默认并发 3 · 超时 600s）
        </p>
      </div>

      <div class="flex items-center gap-2">
        <button
          type="button"
          class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[12px] text-slate-600 dark:text-slate-300 inline-flex items-center gap-1 whitespace-nowrap"
          @click="fetchTasks(false)"
        >
          <RefreshCw class="w-3.5 h-3.5" />
          <span>刷新</span>
        </button>
        <button
          type="button"
          class="h-8 px-3 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[12px] text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap"
          @click="apiModalOpen = true"
        >
          <Code2 class="w-3.5 h-3.5 text-[#1476ff]" />
          <span>API 调用</span>
        </button>
        <button
          type="button"
          class="h-8 px-3 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[12px] text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap"
          @click="
            templateModalInitialId = null;
            templateModalOpen = true;
          "
        >
          <FileText class="w-3.5 h-3.5 text-[#1476ff]" />
          <span>任务模板</span>
          <span class="text-[11px] text-slate-400 font-mono tabular-nums">
            {{ templates.length }}
          </span>
        </button>
        <button
          type="button"
          class="h-8 px-3.5 rounded-md bg-[#1476ff] hover:bg-[#0f64db] text-white text-[12.5px] font-medium inline-flex items-center gap-1.5 transition-colors whitespace-nowrap"
          @click="openCreate()"
        >
          <Plus class="w-4 h-4" />
          <span>新建单次任务</span>
        </button>
      </div>
    </div>

    <!-- Filter Bar -->
    <div
      class="shrink-0 px-6 py-2.5 bg-white/70 dark:bg-[#151820] border-b border-slate-200 dark:border-[#2a2f3c] flex flex-wrap items-center justify-between gap-2.5"
    >
      <div class="flex items-center gap-2">
        <select
          v-model="statusFilter"
          class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px] text-slate-700 dark:text-slate-200"
        >
          <option value="">全部状态</option>
          <option value="queued">排队中</option>
          <option value="running">执行中</option>
          <option value="succeeded">已完成</option>
          <option value="failed">执行失败</option>
          <option value="timeout">执行超时</option>
          <option value="cancelled">已取消</option>
        </select>

        <select
          v-model="triggerFilter"
          class="h-8 px-2.5 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12px] text-slate-700 dark:text-slate-200"
        >
          <option value="">全部触发来源</option>
          <option value="manual">控制台手动</option>
          <option value="api">同步 API</option>
          <option value="schedule">定时触发</option>
        </select>
      </div>

      <div class="relative w-full sm:w-64">
        <Search
          class="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none"
        />
        <input
          v-model="searchQuery"
          type="text"
          placeholder="搜索任务标题、目标或 ID..."
          class="w-full h-8 pl-8 pr-3 rounded-md border border-slate-200 dark:border-[#323846] bg-white dark:bg-[#12151c] text-[12.5px] focus:outline-none focus:border-[#1476ff]"
        />
      </div>
    </div>

    <!-- Error Banner -->
    <div
      v-if="loadError"
      class="mx-6 mt-4 p-3 rounded-lg bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-800/60 text-[12.5px] text-rose-700 dark:text-rose-300 flex items-center justify-between"
    >
      <span class="inline-flex items-center gap-2">
        <AlertTriangle class="w-4 h-4 shrink-0" />
        <span>{{ loadError }}</span>
      </span>
      <button type="button" class="underline text-[12px]" @click="fetchTasks(false)">
        重试
      </button>
    </div>

    <!-- Split Main Stage: Task List + Detail Inspector -->
    <div class="flex-1 min-h-0 px-6 py-4 flex flex-col lg:flex-row gap-4 overflow-hidden">
      <!-- Left List -->
      <div
        class="w-full lg:w-[390px] shrink-0 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] flex flex-col min-h-0 overflow-hidden"
      >
        <div
          class="h-10 shrink-0 px-3.5 border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between text-[12px] text-slate-500"
        >
          <span>执行记录</span>
          <span class="font-mono tabular-nums">{{ tasks.length }} 条</span>
        </div>

        <div class="flex-1 min-h-0 overflow-y-auto divide-y divide-slate-100 dark:divide-[#242936]">
          <div
            v-if="loading && tasks.length === 0"
            class="py-12 flex items-center justify-center gap-2 text-[13px] text-slate-500"
          >
            <Loader2 class="w-4 h-4 animate-spin text-[#1476ff]" />
            <span>正在加载任务记录...</span>
          </div>

          <div
            v-else-if="tasks.length === 0"
            class="py-14 px-5 text-center space-y-2.5"
          >
            <Terminal class="w-7 h-7 text-slate-300 dark:text-slate-600 mx-auto" />
            <div class="text-[13.5px] font-medium text-slate-700 dark:text-slate-200">
              暂无单次任务记录
            </div>
            <p class="text-[12px] text-slate-500">
              可套用「事件研判」等预设变量模板或自由填写目标快速下发单智能体任务。
            </p>
            <button
              type="button"
              class="mt-1 h-8 px-3.5 rounded-md bg-[#1476ff] hover:bg-[#0f64db] text-white text-[12px] font-medium inline-flex items-center gap-1.5"
              @click="openCreate()"
            >
              <Plus class="w-3.5 h-3.5" />
              <span>新建单次任务</span>
            </button>
          </div>

          <button
            v-for="item in tasks"
            :key="item.task_id"
            type="button"
            :class="[
              'w-full text-left px-3.5 py-3 transition-colors block',
              selectedTask?.task_id === item.task_id
                ? 'bg-[#1476ff]/6 dark:bg-[#1476ff]/12'
                : 'hover:bg-slate-50 dark:hover:bg-[#1e222d]',
            ]"
            @click="selectedTaskId = item.task_id"
          >
            <div class="flex items-start justify-between gap-2">
              <div class="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
                {{ item.title || item.goal || item.input }}
              </div>
              <span class="inline-flex items-center gap-1.5 text-[11.5px] text-slate-600 dark:text-slate-300 shrink-0 whitespace-nowrap">
                <span :class="['w-1.5 h-1.5 rounded-full', statusDotClass(item.status)]" />
                <span>{{ statusLabel(item.status) }}</span>
              </span>
            </div>
            <div class="mt-1 flex items-center justify-between gap-2 text-[11.5px] text-slate-500 tabular-nums">
              <span class="truncate font-mono">
                {{ item.agent }} · {{ triggerLabel(item.trigger_source) }}
              </span>
              <span class="shrink-0">{{ item.created_at }}</span>
            </div>
          </button>
        </div>
      </div>

      <!-- Right Detail Inspector -->
      <div
        class="flex-1 min-w-0 min-h-0 rounded-lg bg-white dark:bg-[#181b22] border border-slate-200 dark:border-[#2a2f3c] flex flex-col overflow-hidden"
      >
        <div
          v-if="!selectedTask"
          class="flex-1 flex items-center justify-center text-[13px] text-slate-400"
        >
          请在左侧选择一条单次任务查看目标、边界、验收结果与输出报告
        </div>

        <template v-else>
          <!-- Detail Header -->
          <div
            class="shrink-0 px-5 py-3.5 border-b border-slate-200 dark:border-[#2a2f3c] flex flex-wrap items-center justify-between gap-3"
          >
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <h2 class="text-[14.5px] font-semibold text-slate-900 dark:text-slate-100 truncate">
                  {{ selectedTask.title || '单次任务执行详情' }}
                </h2>
                <span class="inline-flex items-center gap-1.5 text-[12px] text-slate-600 dark:text-slate-300 shrink-0">
                  <span :class="['w-2 h-2 rounded-full', statusDotClass(selectedTask.status)]" />
                  <span>{{ statusLabel(selectedTask.status) }}</span>
                </span>
              </div>
              <div class="mt-1 text-[11.5px] text-slate-500 font-mono tabular-nums truncate">
                {{ selectedTask.task_id }} · 智能体 {{ selectedTask.agent }} ·
                {{ triggerLabel(selectedTask.trigger_source) }} ·
                耗时 {{ formatDuration(selectedTask.duration_ms) }} · 超时 {{ selectedTask.timeout_sec }}s
              </div>
            </div>

            <div class="flex items-center gap-2 shrink-0">
              <button
                v-if="selectedTask.status === 'queued' || selectedTask.status === 'running'"
                type="button"
                :disabled="cancelling"
                class="h-8 px-3 rounded-md border border-rose-200 dark:border-rose-900/60 text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/30 text-[12px] inline-flex items-center gap-1.5 whitespace-nowrap"
                @click="handleCancelSelected"
              >
                <StopCircle class="w-3.5 h-3.5" />
                <span>中断任务</span>
              </button>
              <button
                type="button"
                class="h-8 px-3 rounded-md border border-slate-200 dark:border-[#323846] hover:bg-slate-50 dark:hover:bg-[#222733] text-[12px] text-slate-700 dark:text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap"
                @click="handleRerunSelected"
              >
                <RotateCcw class="w-3.5 h-3.5" />
                <span>重新执行</span>
              </button>
            </div>
          </div>

          <!-- Detail Scroll Body -->
          <div class="flex-1 min-h-0 overflow-y-auto px-5 py-4 space-y-4">
            <!-- Error Alert -->
            <div
              v-if="selectedTask.error_message"
              class="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-800/60 text-[12.5px] text-rose-700 dark:text-rose-300"
            >
              <div class="font-medium">
                {{ selectedTask.error_code || 'EXECUTION_FAILED' }}
              </div>
              <div class="mt-0.5">{{ selectedTask.error_message }}</div>
            </div>

            <!-- Goal & Boundaries -->
            <div class="grid grid-cols-1 gap-3">
              <div class="p-3.5 rounded-lg border border-slate-200 dark:border-[#2a2f3c] bg-slate-50/60 dark:bg-[#14171f]">
                <div class="text-[11.5px] font-medium text-slate-500 mb-1">任务目标</div>
                <div class="text-[13px] text-slate-800 dark:text-slate-100 whitespace-pre-wrap leading-relaxed">
                  {{ selectedTask.goal || selectedTask.input }}
                </div>
              </div>

              <div
                v-if="selectedTask.boundaries"
                class="p-3.5 rounded-lg border border-slate-200 dark:border-[#2a2f3c] bg-slate-50/60 dark:bg-[#14171f]"
              >
                <div class="text-[11.5px] font-medium text-slate-500 mb-1">执行边界与约束</div>
                <div class="text-[12.5px] text-slate-700 dark:text-slate-200 whitespace-pre-wrap leading-relaxed">
                  {{ selectedTask.boundaries }}
                </div>
              </div>
            </div>

            <!-- Variables summary if template triggered -->
            <div
              v-if="selectedTask.variables && Object.keys(selectedTask.variables).length > 0"
              class="p-3 rounded-lg border border-slate-200 dark:border-[#2a2f3c] text-[12px]"
            >
              <div class="text-[11.5px] font-medium text-slate-500 mb-1.5">
                模板变量参数
                <span v-if="selectedTask.template_id" class="font-mono ml-1 text-slate-400">
                  ({{ selectedTask.template_id }})
                </span>
              </div>
              <div class="flex flex-wrap gap-x-4 gap-y-1 font-mono text-slate-700 dark:text-slate-200">
                <span v-for="(val, key) in selectedTask.variables" :key="key">
                  <span class="text-slate-400">{{ key }}=</span>{{ val }}
                </span>
              </div>
            </div>

            <!-- Acceptance Criteria Results -->
            <div
              v-if="(selectedTask.criteria_results && selectedTask.criteria_results.length) || (selectedTask.acceptance_criteria && selectedTask.acceptance_criteria.length)"
              class="space-y-2"
            >
              <div class="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                验收条件核验
              </div>
              <div class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] divide-y divide-slate-100 dark:divide-[#242936]">
                <div
                  v-for="(c, idx) in (selectedTask.criteria_results?.length ? selectedTask.criteria_results : selectedTask.acceptance_criteria)"
                  :key="idx"
                  class="px-3.5 py-2.5 flex items-start justify-between gap-3 text-[12.5px]"
                >
                  <div class="flex items-start gap-2 min-w-0">
                    <CheckCircle2
                      v-if="'status' in c && c.status === 'satisfied'"
                      class="w-4 h-4 text-emerald-500 shrink-0 mt-0.5"
                    />
                    <Clock
                      v-else
                      class="w-4 h-4 text-slate-400 shrink-0 mt-0.5"
                    />
                    <div class="min-w-0">
                      <div class="text-slate-800 dark:text-slate-100">{{ c.title }}</div>
                      <div
                        v-if="'note' in c && c.note"
                        class="text-[11.5px] text-slate-500 mt-0.5"
                      >
                        {{ c.note }}
                      </div>
                    </div>
                  </div>
                  <span class="text-[11.5px] font-mono text-slate-400 shrink-0">
                    {{ c.id }}
                  </span>
                </div>
              </div>
            </div>

            <!-- Structured Output JSON -->
            <div v-if="selectedTask.result_json" class="space-y-1.5">
              <div class="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                结构化输出 (JSON)
              </div>
              <pre
                class="p-3.5 rounded-lg bg-slate-900 dark:bg-[#0d1016] text-slate-100 text-[12px] font-mono overflow-x-auto leading-relaxed"
              >{{ JSON.stringify(selectedTask.result_json, null, 2) }}</pre>
            </div>

            <!-- Report / Text Output -->
            <div v-if="selectedTask.result_text" class="space-y-1.5">
              <div class="text-[12px] font-medium text-slate-700 dark:text-slate-200">
                执行结论输出
              </div>
              <pre
                class="p-3.5 rounded-lg border border-slate-200 dark:border-[#2a2f3c] bg-slate-50 dark:bg-[#12151c] text-slate-800 dark:text-slate-100 text-[12.5px] whitespace-pre-wrap leading-relaxed font-sans"
              >{{ selectedTask.result_text }}</pre>
            </div>

            <div
              v-else-if="selectedTask.status === 'queued' || selectedTask.status === 'running'"
              class="p-4 rounded-lg border border-slate-200 dark:border-[#2a2f3c] flex items-center gap-2.5 text-[12.5px] text-slate-600 dark:text-slate-300"
            >
              <Loader2 class="w-4 h-4 animate-spin text-[#1476ff]" />
              <span>智能体正在 Agno 运行时中执行该任务，结果将自动刷新...</span>
            </div>
          </div>
        </template>
      </div>
    </div>

    <!-- Modals & Drawers -->
    <SingleTaskCreateDrawer
      :open="createOpen"
      :profiles="profiles"
      :templates="templates"
      :initial-template-id="createInitialTplId"
      @close="createOpen = false"
      @created="handleTaskCreated"
      @open-templates="
        (tplId) => {
          templateModalInitialId = tplId || null;
          templateModalOpen = true;
        }
      "
      @templates-updated="(items) => (templates = items)"
      @toast="(msg, type) => emit('toast', msg, type)"
    />

    <SingleTaskTemplateModal
      :open="templateModalOpen"
      :templates="templates"
      :profiles="profiles"
      :initial-template-id="templateModalInitialId"
      @close="templateModalOpen = false"
      @updated="(items) => (templates = items)"
      @use-template="
        (tpl) => {
          templateModalOpen = false;
          openCreate(tpl.id);
        }
      "
      @toast="(msg, type) => emit('toast', msg, type)"
    />

    <TaskApiGuideModal
      :open="apiModalOpen"
      mode="single"
      :single-templates="templates"
      @close="apiModalOpen = false"
      @executed="fetchTasks(true)"
      @toast="(msg, type) => emit('toast', msg, type)"
    />
  </div>
</template>
