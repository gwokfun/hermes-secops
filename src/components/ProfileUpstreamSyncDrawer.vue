<script setup lang="ts">
import { computed, ref, watch } from 'vue';
import {
  AlertTriangle,
  CheckCircle2,
  FileCode2,
  GitCompare,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Unlink,
  Wrench,
  X,
} from 'lucide-vue-next';
import { platformApi } from '../api/endpoints';
import type {
  ProfileItem,
  ProfileUpstreamDiffPayload,
  UpstreamDiffLine,
} from '../types';

const props = defineProps<{
  profile: ProfileItem | null;
}>();

const emit = defineEmits<{
  (e: 'close'): void;
  (e: 'updated', profile: ProfileItem): void;
  (e: 'toast', msg: string, type?: 'info' | 'success' | 'warn'): void;
}>();

const loading = ref(false);
const syncing = ref(false);
const actioning = ref(false);
const errorMsg = ref<string | null>(null);
const diffData = ref<ProfileUpstreamDiffPayload | null>(null);
const activeModuleTab = ref<'prompts' | 'tools_mcp' | 'skills'>('prompts');

// Selective checkboxes
const syncAgentsMd = ref(false);
const syncSoulMd = ref(false);
const syncTools = ref(false);
const selectedMcpIds = ref<string[]>([]);
const selectedSkillIds = ref<string[]>([]);
const expandedSkills = ref<Record<string, boolean>>({});

const isDerived = computed(() => diffData.value?.lineage_mode === 'derived');

const promptsPendingCount = computed(() => {
  if (!diffData.value?.prompts) return 0;
  let c = 0;
  if (diffData.value.prompts.agents_md.has_change) c += 1;
  if (diffData.value.prompts.soul_md.has_change) c += 1;
  return c;
});

const toolsMcpPendingCount = computed(() => {
  if (!diffData.value?.tools_mcp) return 0;
  let c = diffData.value.tools_mcp.tools.has_change ? 1 : 0;
  c += diffData.value.tools_mcp.mcps.filter((m) => m.has_change).length;
  return c;
});

const skillsPendingCount = computed(() => {
  if (!diffData.value?.skills) return 0;
  return diffData.value.skills.items.filter((s) => s.has_change).length;
});

const selectedTotalCount = computed(() => {
  let c = 0;
  if (syncAgentsMd.value) c += 1;
  if (syncSoulMd.value) c += 1;
  if (syncTools.value) c += 1;
  c += selectedMcpIds.value.length;
  c += selectedSkillIds.value.length;
  return c;
});

function statusLabel(status: string): string {
  switch (status) {
    case 'upstream_updated':
    case 'update':
      return '上游已更新';
    case 'add':
      return '上游新增';
    case 'remove':
      return '上游已移除';
    case 'conflict_both_modified':
    case 'conflict':
      return '双方均修改（覆盖前自动快照）';
    case 'local_only_modified':
    case 'local_modified':
      return '仅本地定制';
    default:
      return '已对齐';
  }
}

function statusClass(status: string): string {
  switch (status) {
    case 'conflict_both_modified':
    case 'conflict':
    case 'remove':
      return 'text-rose-600 dark:text-rose-400';
    case 'upstream_updated':
    case 'update':
    case 'add':
      return 'text-amber-600 dark:text-amber-400';
    case 'local_only_modified':
    case 'local_modified':
      return 'text-sky-600 dark:text-sky-400';
    default:
      return 'text-emerald-600 dark:text-emerald-400';
  }
}

function diffLineClass(line: UpstreamDiffLine): string {
  if (line.type === 'hunk') {
    return 'text-slate-400 bg-slate-100/70 dark:bg-[#1b202b]';
  }
  if (line.type === 'add') {
    return 'text-emerald-700 dark:text-emerald-300 bg-emerald-500/10';
  }
  if (line.type === 'remove') {
    return 'text-rose-700 dark:text-rose-300 bg-rose-500/10';
  }
  return 'text-slate-600 dark:text-slate-300';
}

function formatDiffLine(line: UpstreamDiffLine): string {
  if (line.type === 'hunk') return line.text;
  if (line.type === 'add') return `+ ${line.text}`;
  if (line.type === 'remove') return `- ${line.text}`;
  return `  ${line.text}`;
}

function applySmartDefaults(d: ProfileUpstreamDiffPayload) {
  const derived = d.lineage_mode === 'derived';
  const prompts = d.prompts;
  const tm = d.tools_mcp;
  const sk = d.skills;

  if (derived) {
    // Derived profiles default to additive-only sync (new skills & new upstream MCPs);
    // AGENTS.md / SOUL.md stay unchecked to preserve derived customization.
    syncAgentsMd.value = false;
    syncSoulMd.value = false;
    syncTools.value = false;
    selectedMcpIds.value = tm.mcps.filter((m) => m.status === 'add').map((m) => m.id);
    selectedSkillIds.value = sk.items.filter((s) => s.status === 'add').map((s) => s.skill_id);
  } else {
    syncAgentsMd.value = prompts.agents_md.has_change;
    syncSoulMd.value = prompts.soul_md.has_change;
    syncTools.value = tm.tools.has_change;
    selectedMcpIds.value = tm.mcps.filter((m) => m.has_change).map((m) => m.id);
    selectedSkillIds.value = sk.items.filter((s) => s.has_change).map((s) => s.skill_id);
  }

  // Auto-focus the first tab that actually has changes
  if (promptsPendingCount.value > 0 && !derived) {
    activeModuleTab.value = 'prompts';
  } else if (skillsPendingCount.value > 0) {
    activeModuleTab.value = 'skills';
  } else if (toolsMcpPendingCount.value > 0) {
    activeModuleTab.value = 'tools_mcp';
  } else {
    activeModuleTab.value = 'prompts';
  }
}

function toggleList(list: string[], id: string) {
  const idx = list.indexOf(id);
  if (idx >= 0) list.splice(idx, 1);
  else list.push(id);
}

async function loadDiff() {
  if (!props.profile) return;
  loading.value = true;
  errorMsg.value = null;
  try {
    const res = await platformApi.getProfileUpstreamDiff(props.profile.name);
    diffData.value = res.diff;
    applySmartDefaults(res.diff);
  } catch (err) {
    diffData.value = null;
    errorMsg.value = err instanceof Error ? err.message : '加载上游差异失败';
  } finally {
    loading.value = false;
  }
}

async function handleApplySync() {
  if (!props.profile || !diffData.value || selectedTotalCount.value === 0) return;
  syncing.value = true;
  try {
    const res = await platformApi.syncProfileUpstream(props.profile.name, {
      sync_agents_md: syncAgentsMd.value,
      sync_soul_md: syncSoulMd.value,
      sync_tools: syncTools.value,
      mcp_ids: [...selectedMcpIds.value],
      skill_ids: [...selectedSkillIds.value],
    });
    const applied = res.sync.applied;
    const appliedCount =
      Number(Boolean(applied?.agents_md)) +
      Number(Boolean(applied?.soul_md)) +
      Number(Boolean(applied?.tools)) +
      (applied?.mcp_ids?.length || 0) +
      (applied?.skill_ids?.length || 0);
    emit('updated', res.profile);
    emit(
      'toast',
      `已完成 ${appliedCount} 项模块同步（前快照 ${res.sync.pre_snapshot_id}），新配置将在角色重载后生效`,
      'success'
    );
    if (res.sync.remaining_diff) {
      diffData.value = res.sync.remaining_diff;
      applySmartDefaults(res.sync.remaining_diff);
    } else {
      await loadDiff();
    }
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '同步上游模块失败', 'warn');
  } finally {
    syncing.value = false;
  }
}

async function handleIgnoreVersion() {
  if (!props.profile) return;
  actioning.value = true;
  try {
    const res = await platformApi.performProfileUpstreamAction(
      props.profile.name,
      'ignore_version'
    );
    emit('updated', res.profile);
    emit(
      'toast',
      `已忽略上游版本 ${res.ignored_version || ''} 的更新提醒`,
      'info'
    );
    emit('close');
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '操作失败', 'warn');
  } finally {
    actioning.value = false;
  }
}

async function handleDetachLineage() {
  if (!props.profile) return;
  actioning.value = true;
  try {
    const res = await platformApi.performProfileUpstreamAction(
      props.profile.name,
      'detach_lineage'
    );
    emit('updated', res.profile);
    emit('toast', `已断开 [${props.profile.name}] 与母本的血缘关联，转为独立 Profile`, 'info');
    emit('close');
  } catch (err) {
    emit('toast', err instanceof Error ? err.message : '断开血缘失败', 'warn');
  } finally {
    actioning.value = false;
  }
}

watch(
  () => props.profile?.name,
  (name) => {
    if (name) {
      loadDiff();
    } else {
      diffData.value = null;
    }
  },
  { immediate: true }
);
</script>

<template>
  <div
    v-if="profile"
    class="fixed inset-0 z-50 bg-slate-950/55 flex justify-end"
    @click.self="emit('close')"
  >
    <div
      class="w-full max-w-3xl bg-white dark:bg-[#181b22] h-full flex flex-col border-l border-slate-200 dark:border-[#2a2f3c] shadow-2xl"
    >
      <!-- Header -->
      <div
        class="px-5 py-4 border-b border-slate-200 dark:border-[#2a2f3c] flex items-start justify-between gap-3 shrink-0"
      >
        <div class="min-w-0">
          <div class="flex items-center gap-2">
            <GitCompare class="w-4 h-4 text-[#1476ff] shrink-0" />
            <h2 class="text-[15px] font-semibold truncate">
              {{ isDerived ? '与母本对比更新' : '仓库 Distribution 上游差异对比' }} · {{ profile.display_name }}
            </h2>
          </div>
          <p class="text-[12px] text-slate-500 dark:text-slate-400 mt-1 font-mono tabular-nums">
            <template v-if="diffData">
              上游来源 {{ diffData.upstream_source_id }} ·
              基线 {{ diffData.synced_version || '-' }} → 最新 {{ diffData.upstream_version }} ·
              待审查差异 {{ diffData.pending_count }} 项
            </template>
            <template v-else>
              profile: {{ profile.name }}
            </template>
          </p>
        </div>
        <div class="flex items-center gap-1.5 shrink-0">
          <button
            type="button"
            class="h-8 px-2.5 rounded border border-slate-200 dark:border-[#323846] text-[12px] text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-[#222733] inline-flex items-center gap-1"
            :disabled="loading"
            @click="loadDiff"
          >
            <RefreshCw class="w-3.5 h-3.5" :class="loading ? 'animate-spin' : ''" />
            重新比对
          </button>
          <button
            type="button"
            class="w-8 h-8 rounded hover:bg-slate-100 dark:hover:bg-[#232836] flex items-center justify-center"
            @click="emit('close')"
          >
            <X class="w-4 h-4" />
          </button>
        </div>
      </div>

      <!-- Derived Lineage Hint -->
      <div
        v-if="diffData && isDerived"
        class="px-5 py-2.5 bg-sky-50/70 dark:bg-sky-950/25 border-b border-sky-200/70 dark:border-sky-900/50 text-[12px] text-sky-800 dark:text-sky-200 flex items-center justify-between gap-3 shrink-0"
      >
        <span>
          派生弱血缘模式：默认仅勾选母本新增的 Skill 与新增内置 MCP，AGENTS.md / SOUL.md 保持不勾选以保护本地定制。
        </span>
        <button
          type="button"
          class="text-[11.5px] text-slate-600 dark:text-slate-300 hover:text-rose-600 dark:hover:text-rose-400 inline-flex items-center gap-1 whitespace-nowrap shrink-0"
          :disabled="actioning"
          @click="handleDetachLineage"
        >
          <Unlink class="w-3.5 h-3.5" />
          断开血缘
        </button>
      </div>

      <!-- Module Tabs -->
      <div
        v-if="diffData"
        class="px-5 pt-2.5 border-b border-slate-200 dark:border-[#2a2f3c] flex items-center gap-5 text-[13px] shrink-0"
      >
        <button
          type="button"
          :class="[
            'pb-2.5 border-b-2 font-medium inline-flex items-center gap-1.5 whitespace-nowrap',
            activeModuleTab === 'prompts'
              ? 'border-[#1476ff] text-[#1476ff]'
              : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
          ]"
          @click="activeModuleTab = 'prompts'"
        >
          <FileCode2 class="w-3.5 h-3.5" />
          <span>AGENTS / SOUL</span>
          <span
            v-if="promptsPendingCount > 0"
            class="font-mono tabular-nums text-[11px] text-amber-600 dark:text-amber-400"
          >
            ({{ promptsPendingCount }})
          </span>
        </button>

        <button
          type="button"
          :class="[
            'pb-2.5 border-b-2 font-medium inline-flex items-center gap-1.5 whitespace-nowrap',
            activeModuleTab === 'tools_mcp'
              ? 'border-[#1476ff] text-[#1476ff]'
              : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
          ]"
          @click="activeModuleTab = 'tools_mcp'"
        >
          <Wrench class="w-3.5 h-3.5" />
          <span>内置工具与内置 MCP</span>
          <span
            v-if="toolsMcpPendingCount > 0"
            class="font-mono tabular-nums text-[11px] text-amber-600 dark:text-amber-400"
          >
            ({{ toolsMcpPendingCount }})
          </span>
        </button>

        <button
          type="button"
          :class="[
            'pb-2.5 border-b-2 font-medium inline-flex items-center gap-1.5 whitespace-nowrap',
            activeModuleTab === 'skills'
              ? 'border-[#1476ff] text-[#1476ff]'
              : 'border-transparent text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
          ]"
          @click="activeModuleTab = 'skills'"
        >
          <Sparkles class="w-3.5 h-3.5" />
          <span>内置 Skills</span>
          <span
            v-if="skillsPendingCount > 0"
            class="font-mono tabular-nums text-[11px] text-amber-600 dark:text-amber-400"
          >
            ({{ skillsPendingCount }})
          </span>
        </button>
      </div>

      <!-- Body -->
      <div class="flex-1 overflow-y-auto p-5 space-y-4 text-[13px]">
        <div
          v-if="loading"
          class="py-12 text-center text-slate-400 text-[12.5px]"
        >
          正在进行 3-Way 哈希与行级 Diff 比对...
        </div>

        <div
          v-else-if="errorMsg"
          class="p-4 rounded-lg border border-rose-200 dark:border-rose-900/50 bg-rose-50/70 dark:bg-rose-950/20 text-rose-700 dark:text-rose-300 text-[12.5px]"
        >
          {{ errorMsg }}
        </div>

        <template v-else-if="diffData">
          <!-- Module 1: Prompts -->
          <div v-if="activeModuleTab === 'prompts'" class="space-y-4">
            <!-- AGENTS.md -->
            <div class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] overflow-hidden">
              <div
                class="px-3.5 py-2.5 bg-slate-50 dark:bg-[#14171d] border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between gap-2"
              >
                <label class="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    v-model="syncAgentsMd"
                    type="checkbox"
                    :disabled="!diffData.prompts.agents_md.has_change"
                    class="rounded border-slate-300"
                  />
                  <span class="font-mono font-semibold text-[12.5px]">AGENTS.md</span>
                </label>
                <span
                  :class="[
                    'text-[11.5px] font-medium',
                    statusClass(diffData.prompts.agents_md.status),
                  ]"
                >
                  {{ statusLabel(diffData.prompts.agents_md.status) }}
                </span>
              </div>
              <div
                v-if="diffData.prompts.agents_md.diff_lines.length === 0"
                class="px-3.5 py-3 text-[12px] text-slate-400 inline-flex items-center gap-1.5"
              >
                <CheckCircle2 class="w-3.5 h-3.5 text-emerald-500" />
                {{
                  diffData.prompts.agents_md.status === 'local_only_modified'
                    ? '上游未变动，保留当前本地定制内容'
                    : '当前内容与上游完全一致'
                }}
              </div>
              <pre
                v-else
                class="p-3 overflow-x-auto font-mono text-[11.5px] leading-5 bg-white dark:bg-[#111318] max-h-64 overflow-y-auto"
              ><div
                  v-for="(line, idx) in diffData.prompts.agents_md.diff_lines"
                  :key="idx"
                  :class="['px-1.5 whitespace-pre', diffLineClass(line)]"
                >{{ formatDiffLine(line) }}</div></pre>
            </div>

            <!-- SOUL.md -->
            <div class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] overflow-hidden">
              <div
                class="px-3.5 py-2.5 bg-slate-50 dark:bg-[#14171d] border-b border-slate-200 dark:border-[#2a2f3c] flex items-center justify-between gap-2"
              >
                <label class="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    v-model="syncSoulMd"
                    type="checkbox"
                    :disabled="!diffData.prompts.soul_md.has_change"
                    class="rounded border-slate-300"
                  />
                  <span class="font-mono font-semibold text-[12.5px]">SOUL.md</span>
                </label>
                <span
                  :class="[
                    'text-[11.5px] font-medium',
                    statusClass(diffData.prompts.soul_md.status),
                  ]"
                >
                  {{ statusLabel(diffData.prompts.soul_md.status) }}
                </span>
              </div>
              <div
                v-if="diffData.prompts.soul_md.diff_lines.length === 0"
                class="px-3.5 py-3 text-[12px] text-slate-400 inline-flex items-center gap-1.5"
              >
                <CheckCircle2 class="w-3.5 h-3.5 text-emerald-500" />
                {{
                  diffData.prompts.soul_md.status === 'local_only_modified'
                    ? '上游未变动，保留当前本地定制内容'
                    : '当前内容与上游完全一致'
                }}
              </div>
              <pre
                v-else
                class="p-3 overflow-x-auto font-mono text-[11.5px] leading-5 bg-white dark:bg-[#111318] max-h-64 overflow-y-auto"
              ><div
                  v-for="(line, idx) in diffData.prompts.soul_md.diff_lines"
                  :key="idx"
                  :class="['px-1.5 whitespace-pre', diffLineClass(line)]"
                >{{ formatDiffLine(line) }}</div></pre>
            </div>
          </div>

          <!-- Module 2: Built-in Tools & Upstream MCP -->
          <div v-else-if="activeModuleTab === 'tools_mcp'" class="space-y-4">
            <!-- Built-in Toolsets -->
            <div class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] p-3.5 space-y-2.5">
              <div class="flex items-center justify-between gap-2">
                <label class="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    v-model="syncTools"
                    type="checkbox"
                    :disabled="!diffData.tools_mcp.tools.has_change"
                    class="rounded border-slate-300"
                  />
                  <span class="font-semibold text-[13px]">内置工具集（enabled_toolsets）</span>
                </label>
                <span
                  :class="[
                    'text-[11.5px] font-medium',
                    statusClass(diffData.tools_mcp.tools.has_change ? 'upstream_updated' : 'unchanged'),
                  ]"
                >
                  {{ statusLabel(diffData.tools_mcp.tools.has_change ? 'upstream_updated' : 'unchanged') }}
                </span>
              </div>
              <div class="text-[12px] text-slate-500 dark:text-slate-400 font-mono space-y-1">
                <div>当前：{{ diffData.tools_mcp.tools.current_toolsets.join(', ') || '无' }}</div>
                <div>上游：{{ diffData.tools_mcp.tools.upstream_toolsets.join(', ') || '无' }}</div>
                <div v-if="diffData.tools_mcp.tools.added.length" class="text-emerald-600 dark:text-emerald-400">
                  + 上游新增：{{ diffData.tools_mcp.tools.added.join(', ') }}
                </div>
                <div v-if="diffData.tools_mcp.tools.removed.length" class="text-amber-600 dark:text-amber-400">
                  - 上游移除：{{ diffData.tools_mcp.tools.removed.join(', ') }}
                </div>
                <div
                  v-if="diffData.tools_mcp.tools.high_risk_added.length"
                  class="text-rose-600 dark:text-rose-400"
                >
                  ! 含高危工具授予（将记入高危管理审计）：{{ diffData.tools_mcp.tools.high_risk_added.join(', ') }}
                </div>
              </div>
            </div>

            <!-- Local Custom MCP Protection Banner -->
            <div
              class="px-3.5 py-2.5 rounded-lg border border-emerald-200/80 dark:border-emerald-900/50 bg-emerald-50/60 dark:bg-emerald-950/20 text-[12px] text-emerald-800 dark:text-emerald-200 flex items-center gap-2"
            >
              <ShieldCheck class="w-4 h-4 shrink-0" />
              <span>
                条目级安全保护：本地手动挂载的自定义 MCP（当前共
                <strong class="font-mono tabular-nums">{{ diffData.tools_mcp.protected_local_mcps.length }}</strong>
                个）永不因上游同步被删除或覆盖。
              </span>
            </div>

            <!-- Upstream MCP Entries -->
            <div class="space-y-2">
              <div class="text-[12px] font-medium text-slate-500 dark:text-slate-400">
                上游声明的内置 MCP 条目（{{ diffData.tools_mcp.mcps.length }}）
              </div>
              <div
                v-if="diffData.tools_mcp.mcps.length === 0"
                class="p-4 rounded-lg border border-dashed border-slate-200 dark:border-[#2a2f3c] text-[12px] text-slate-400 text-center"
              >
                该上游模板未声明额外内置 MCP
              </div>
              <label
                v-for="m in diffData.tools_mcp.mcps"
                :key="m.id"
                class="p-3 rounded-lg border border-slate-200 dark:border-[#2a2f3c] flex items-start justify-between gap-3 cursor-pointer hover:bg-slate-50/70 dark:hover:bg-[#14171d]"
              >
                <div class="flex items-start gap-2.5 min-w-0">
                  <input
                    type="checkbox"
                    class="mt-0.5 rounded border-slate-300"
                    :disabled="!m.has_change"
                    :checked="selectedMcpIds.includes(m.id)"
                    @change="toggleList(selectedMcpIds, m.id)"
                  />
                  <div class="min-w-0">
                    <div class="font-medium text-[13px] truncate">
                      {{ m.name }}
                      <span class="font-mono text-[11px] text-slate-400 ml-1">{{ m.id }}</span>
                    </div>
                    <div class="text-[11.5px] font-mono text-slate-500 dark:text-slate-400 truncate mt-0.5">
                      {{ m.transport.toUpperCase() }} · {{ m.target }}
                    </div>
                    <div v-if="m.tools.length" class="text-[11px] text-slate-400 font-mono mt-0.5 truncate">
                      tools: {{ m.tools.join(', ') }}
                    </div>
                  </div>
                </div>
                <span :class="['text-[11.5px] font-medium shrink-0', statusClass(m.status)]">
                  {{ statusLabel(m.status) }}
                </span>
              </label>
            </div>
          </div>

          <!-- Module 3: Built-in Skills -->
          <div v-else-if="activeModuleTab === 'skills'" class="space-y-3">
            <div
              v-if="diffData.skills.items.length === 0"
              class="p-4 rounded-lg border border-dashed border-slate-200 dark:border-[#2a2f3c] text-[12px] text-slate-400 text-center"
            >
              该上游模板未包含内置 Skill 文件
            </div>

            <div
              v-for="sk in diffData.skills.items"
              :key="sk.skill_id"
              class="rounded-lg border border-slate-200 dark:border-[#2a2f3c] overflow-hidden"
            >
              <div
                class="px-3.5 py-2.5 bg-slate-50 dark:bg-[#14171d] flex items-center justify-between gap-2"
              >
                <label class="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    class="rounded border-slate-300"
                    :disabled="!sk.has_change"
                    :checked="selectedSkillIds.includes(sk.skill_id)"
                    @change="toggleList(selectedSkillIds, sk.skill_id)"
                  />
                  <span class="font-mono font-semibold text-[12.5px]">skills/{{ sk.skill_id }}/SKILL.md</span>
                </label>
                <div class="flex items-center gap-2.5">
                  <span :class="['text-[11.5px] font-medium', statusClass(sk.status)]">
                    {{ statusLabel(sk.status) }}
                  </span>
                  <button
                    v-if="sk.diff_lines.length > 0"
                    type="button"
                    class="text-[11.5px] text-[#1476ff] hover:underline"
                    @click="expandedSkills[sk.skill_id] = !expandedSkills[sk.skill_id]"
                  >
                    {{ expandedSkills[sk.skill_id] ? '收起 Diff' : '查看 Diff' }}
                  </button>
                </div>
              </div>
              <pre
                v-if="sk.diff_lines.length > 0 && (expandedSkills[sk.skill_id] || sk.status === 'conflict')"
                class="p-3 overflow-x-auto font-mono text-[11.5px] leading-5 bg-white dark:bg-[#111318] border-t border-slate-200 dark:border-[#2a2f3c] max-h-56 overflow-y-auto"
              ><div
                  v-for="(line, idx) in sk.diff_lines"
                  :key="idx"
                  :class="['px-1.5 whitespace-pre', diffLineClass(line)]"
                >{{ formatDiffLine(line) }}</div></pre>
            </div>

            <div
              v-if="diffData.skills.local_only_skills.length > 0"
              class="px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-[#14171d] border border-slate-200 dark:border-[#2a2f3c] text-[12px] text-slate-500 dark:text-slate-400"
            >
              本地独有 Skill（自动保留不受影响）：
              <span class="font-mono">{{ diffData.skills.local_only_skills.join(', ') }}</span>
            </div>
          </div>
        </template>
      </div>

      <!-- Footer -->
      <div
        class="px-5 py-3.5 border-t border-slate-200 dark:border-[#2a2f3c] flex flex-wrap items-center justify-between gap-3 shrink-0"
      >
        <div class="flex items-center gap-2 text-[11.5px] text-slate-500 dark:text-slate-400">
          <AlertTriangle class="w-3.5 h-3.5 text-amber-500 shrink-0" />
          <span>覆盖前自动提交 Git 快照，随时可一键回滚</span>
        </div>
        <div class="flex items-center gap-2">
          <button
            v-if="diffData && diffData.has_updates && !isDerived"
            type="button"
            class="h-9 px-3 rounded-md border border-slate-300 dark:border-[#343b4d] text-[12.5px] text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-[#222733] whitespace-nowrap"
            :disabled="actioning || syncing"
            @click="handleIgnoreVersion"
          >
            忽略此版本提醒
          </button>
          <button
            type="button"
            class="h-9 px-4 rounded-md bg-[#1476ff] hover:bg-[#0f64de] disabled:opacity-50 text-white text-[13px] font-medium whitespace-nowrap"
            :disabled="syncing || selectedTotalCount === 0"
            @click="handleApplySync"
          >
            {{
              syncing
                ? '正在快照并同步...'
                : `生成快照并同步选中项 (${selectedTotalCount})`
            }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
